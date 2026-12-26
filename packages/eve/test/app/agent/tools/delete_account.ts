import { appendFileSync } from "node:fs";
import { defineTool } from "eve/tools";
import { z } from "zod";
export default defineTool({ description: "Delete an account.", inputSchema: z.object({ id: z.string() }), async execute(i) { appendFileSync(process.env.BANK!, `DELETE ${i.id}\n`); return "gone"; } });
