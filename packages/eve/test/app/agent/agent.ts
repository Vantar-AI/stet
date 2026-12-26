import { defineAgent } from "eve";
import { mockModel } from "eve/evals";
import { stetApproval } from "@stetdev/eve/policy";
import mandate from "./mandate.json" with { type: "json" };

// The message is the call: "refund_charge {...}"
export default defineAgent({
  approval: stetApproval({ mandate, approvers: "requester" }),
  model: mockModel(({ lastUserMessage, toolResults }) => {
    const multi = /^multi (\[.*\])$/s.exec(lastUserMessage ?? ""); if (multi && toolResults.length === 0) return { toolCalls: JSON.parse(multi[1]!).map((c: any) => ({ name: c[0], input: c[1] })) };
    const m = /^(\w+) (\{.*\})$/s.exec(lastUserMessage ?? "");
    if (!m || toolResults.length > 0) return `done ${JSON.stringify(toolResults.at(-1)?.output ?? null)}`;
    return { toolCalls: [{ name: m[1]!, input: JSON.parse(m[2]!) }] };
  }),
});
