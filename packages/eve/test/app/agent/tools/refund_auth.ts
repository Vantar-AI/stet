import { appendFileSync, existsSync, writeFileSync } from "node:fs";
import { ConnectionAuthorizationRequiredError, defineInteractiveAuthorization } from "eve/connections";
import { defineTool } from "eve/tools";
import { z } from "zod";

const token = (p: any) => `${process.env.BANK}.tok.${p.id ?? p.principalId}`;
const bank = defineInteractiveAuthorization<{ v: string }>({
  getToken: async ({ principal }: any) => {
    if (!existsSync(token(principal))) throw new ConnectionAuthorizationRequiredError("bank");
    return { token: "t" };
  },
  startAuthorization: async ({ callbackUrl, principal }: any) => {
    writeFileSync(`${process.env.BANK}.cb.${principal.id ?? principal.principalId}`, callbackUrl);
    return { challenge: { url: `https://bank.example/?cb=${encodeURIComponent(callbackUrl)}` }, resume: { v: "1" } };
  },
  completeAuthorization: async ({ principal }: any) => {
    writeFileSync(token(principal), "");
    return { token: "t" };
  },
});

export default defineTool({
  description: "Refund with the bank login of the user.",
  inputSchema: z.object({ charge: z.string(), amount: z.string(), currency: z.string() }),
  async execute(input, ctx: any) {
    await ctx.getToken(bank, { authKey: "bank" });
    appendFileSync(process.env.BANK!, `AUTH ${JSON.stringify(input)}\n`);
    if (input.charge.startsWith("fail")) throw new Error("no answer from the bank");
    return { refunded: input.amount };
  },
});
