// One copy of the agent: its own process, its own folder, the shared database.
import pg from "pg";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkCall, endCall, postgresStore, readMandate } from "../engine";
process.env.STET_STATE_DIR = mkdtempSync(join(tmpdir(), "stet-state-"));
const o = JSON.parse(process.argv[2]!);
const s = postgresStore(new pg.Pool({ connectionString: process.env.TEST_PG, max: 4 }) as never, process.env.TEST_KEY!);
const m = readMandate(o.mandate);
const out: string[] = [];
await Promise.all(o.calls.map(async (c: { key: string; args: Record<string, unknown> }) => {
  const a = await s.run(m.agent, (r) => checkCall(r, m, { callKey: c.key, tool: "pay", args: c.args }));
  out.push(a.decision);
  if (a.decision !== "allow" || o.crash) return;
  await Bun.sleep(5);
  await s.run(m.agent, (r) => endCall(r, m.agent, c.key, "ok", "{}"));
}));
console.log(JSON.stringify(out));
process.exit(0);
