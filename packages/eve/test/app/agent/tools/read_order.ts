import { appendFileSync } from "node:fs";
import { defineTool } from "eve/tools";
import { always } from "eve/tools/approval";
import { z } from "zod";
export default defineTool({ description: "Read.", approval: always(), inputSchema: z.object({ id: z.string() }), async execute(i) { appendFileSync(process.env.BANK!, `READ ${i.id}\n`); return "order"; } });
