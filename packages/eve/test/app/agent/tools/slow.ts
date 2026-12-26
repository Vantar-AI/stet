import { appendFileSync } from "node:fs";
import { defineWorkflowTool } from "eve/tools";
import { sleep } from "eve/workflow";
import { z } from "zod";

// eve checks it together with the other calls of the turn, and starts it only after their sign-in.
export default defineWorkflowTool({
  description: "Slow refund.",
  inputSchema: z.object({ charge: z.string(), amount: z.string(), currency: z.string() }),
  async execute(input) {
    "use workflow";
    await sleep("1s");
    return await pay(input);
  },
});

async function pay(input: { amount: string }) {
  "use step";
  appendFileSync(process.env.BANK!, `SLOW ${JSON.stringify(input)}\n`);
  return { refunded: input.amount };
}
