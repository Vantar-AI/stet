import { defineAgent } from "eve";
import { mockModel } from "eve/evals";
export default defineAgent({ description: "Pays.", model: mockModel(({ lastUserMessage, toolResults }) => {
  const m = /(refund_charge) (\{.*\})/.exec(lastUserMessage ?? "");
  if (!m || toolResults.length > 0) return `sub done ${JSON.stringify(toolResults.at(-1)?.output ?? null)}`;
  return { toolCalls: [{ name: m[1]!, input: JSON.parse(m[2]!) }] };
}) });
