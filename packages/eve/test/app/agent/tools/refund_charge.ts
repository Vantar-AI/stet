import { appendFileSync, existsSync, writeFileSync } from "node:fs";
import { defineTool } from "eve/tools";
import { z } from "zod";
export default defineTool({
  description: "Refund a charge.",
  inputSchema: z.object({ charge: z.string(), amount: z.string(), currency: z.string() }),
  async execute(input, ctx: any) {
    appendFileSync(process.env.BANK!, `${JSON.stringify({ ...input, pid: process.pid, NODE_ENV: process.env.NODE_ENV ?? null })}\n`);
    if (input.charge.startsWith("kill") && !existsSync(`${process.env.BANK}.${input.charge}`)) { writeFileSync(`${process.env.BANK}.${input.charge}`, ""); process.kill(process.pid, "SIGKILL"); await new Promise(() => {}); }
    return { refunded: input.amount };
  },
});
