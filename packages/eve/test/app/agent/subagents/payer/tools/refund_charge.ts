import { appendFileSync } from "node:fs";
import { defineTool } from "eve/tools";
import { z } from "zod";
export default defineTool({
  description: "Refund a charge.",
  inputSchema: z.object({ charge: z.string(), amount: z.string(), currency: z.string() }),
  async execute(input) {
    appendFileSync(process.env.BANK!, `${JSON.stringify(input)}\n`);
    if (input.charge === "fails") throw new Error("the bank did not answer");
    return { refunded: input.amount };
  },
});
