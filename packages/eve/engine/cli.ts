#!/usr/bin/env node
// stet-eve: set up, export the receipts, stop and resume. The checks themselves run in the agent.
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { resumeAgent, stopAgent } from "../../../src/killswitch";
import { readMandate } from "./engine";
import { postgresStore } from "./postgres";
import { folderStore, type Store } from "./store";

const HELP = `stet-eve <command>
  init                            Make STET_KEY in .env.local, agent/mandate.json and agent/extensions/stet.ts
  check   [--mandate FILE]        Read the mandate and say if the extension can use it
  export  --to FOLDER             Copy the receipts to a new folder, for: npx @stetdev/stet receipts verify --root FOLDER
  stop    [--reason TEXT]         Stop the agent: each call that Stet checks is denied, in all copies, until resume
  resume                          End the stop
Options: --mandate FILE (default agent/mandate.json). The key and the database come from STET_KEY and
STET_DATABASE_URL (or DATABASE_URL), from the environment or .env.local.`;

const [cmd, ...rest] = process.argv.slice(2);
const flags = new Map<string, string>();
for (let i = 0; i < rest.length; i += 2) {
  const [k, v] = [rest[i]!, rest[i + 1]];
  if (!["--mandate", "--to", "--reason"].includes(k) || v === undefined) fail(`unknown or incomplete option ${k}\n\n${HELP}`);
  flags.set(k, v!);
}
const mandateFile = flags.get("--mandate") ?? "agent/mandate.json";

function fail(text: string): never {
  console.error(`stet-eve: ${text}`);
  process.exit(1);
}

function env(name: string): string | undefined {
  if (process.env[name]) return process.env[name];
  if (!existsSync(".env.local")) return undefined;
  const line = readFileSync(".env.local", "utf8").split("\n").find((l) => l.startsWith(`${name}=`));
  return line?.slice(name.length + 1).trim().replace(/^(["'])(.*)\1$/, "$2") || undefined;
}

async function store(): Promise<Store> {
  const v = env("STET_KEY") ?? fail("STET_KEY is not set");
  const key = v.includes("BEGIN") ? v.replaceAll("\\n", "\n") : Buffer.from(v, "base64").toString("utf8");
  const url = env("STET_DATABASE_URL") ?? env("DATABASE_URL") ?? env("POSTGRES_URL");
  if (!url) {
    const dir = env("STET_DIR") ?? fail("no database is set: STET_DATABASE_URL (or DATABASE_URL), or STET_DIR for a local folder");
    console.error(`stet-eve: no database is set, so this works on the local folder ${dir} only`);
    return folderStore(dir, key);
  }
  const { default: pg } = await import("pg");
  return postgresStore(new pg.Pool({ connectionString: url, max: 1, connectionTimeoutMillis: 10_000, query_timeout: 20_000 }) as never, key);
}

/** The agent and its subagents. eve gives a subagent the approval rule of the agent, but not its extensions. */
function agentDirs(dir = "agent"): string[] {
  const subs = join(dir, "subagents");
  const names = existsSync(subs) ? readdirSync(subs, { withFileTypes: true }).filter((e) => e.isDirectory()) : [];
  return [dir, ...names.flatMap((e) => agentDirs(join(subs, e.name)))];
}

function init(): void {
  const put = (file: string, text: string) => {
    if (existsSync(file)) return console.log(`kept     ${file} (it is there already)`);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
    console.log(`written  ${file}`);
  };
  if (!existsSync("agent")) fail("no agent folder here. Run this in the root of your eve project");
  if (env("STET_KEY")) console.log("kept     STET_KEY (it is set already)");
  else {
    const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const before = existsSync(".env.local") ? readFileSync(".env.local", "utf8") : "";
    appendFileSync(".env.local", `${before && !before.endsWith("\n") ? "\n" : ""}STET_KEY=${Buffer.from(pem).toString("base64")}\n`, { mode: 0o600 });
    console.log("written  STET_KEY in .env.local (a secret: do not commit this file)");
    const ignored = existsSync(".gitignore") && /^\/?\.env(\.local|\*|\*\.local|\.\*)?\s*$/m.test(readFileSync(".gitignore", "utf8"));
    if (!ignored) console.log("WARNING  .env.local is not in .gitignore. Add it before you commit");
  }
  if (!env("STET_DIR") && !env("STET_DATABASE_URL")) {
    appendFileSync(".env.local", "STET_DIR=.stet-eve\n", { mode: 0o600 });
    console.log("written  STET_DIR in .env.local (a folder for eve dev on this computer. eve start and servers need the database)");
  }
  const year = new Date().getUTCFullYear() + 1;
  put("agent/mandate.json", `${JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:example.com/support", signed_by: "person:you@example.com", actions: ["refund"], limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "500.00", currency: "USD" }], tool_map: { refund_charge: { action: "refund", amount_arg: "amount", currency_arg: "currency" } }, human_approval_over: "30.00 USD", expires: `${year}-01-31` }, null, 2)}\n`);
  for (const dir of agentDirs()) put(`${dir}/extensions/stet.ts`, 'export { default } from "@stetdev/eve";\n');
  console.log(`
Now:
1. Edit agent/mandate.json: your agent, your tools, your limits.
2. Add this to agent/agent.ts:

   import { stetApproval } from "@stetdev/eve/policy";
   import mandate from "./mandate.json" with { type: "json" };

   export default defineAgent({
     approval: stetApproval({ mandate, approvers: "requester" }),
     // your other settings
   });

3. For production set STET_KEY and STET_DATABASE_URL (Postgres).`);
}

async function main(): Promise<void> {
  if (cmd === "init") return init();
  if (!cmd || !["check", "export", "stop", "resume"].includes(cmd)) {
    console.log(HELP);
    process.exit(cmd && cmd !== "help" && cmd !== "--help" ? 1 : 0);
  }
  if (!existsSync(mandateFile)) fail(`${mandateFile} is not there`);
  const m = readMandate(JSON.parse(readFileSync(mandateFile, "utf8")));
  if (cmd === "check") {
    const missing = agentDirs().filter((dir) => !["ts", "mts", "js", "mjs"].some((x) => existsSync(join(dir, `extensions/stet.${x}`))));
    if (missing.length) fail(`no receipts for the calls of ${missing.join(", ")}: extensions/stet.ts is missing there. Run: npx @stetdev/eve init`);
  }
  if (cmd === "check") return console.log(`ok: ${m.agent}, mandate ${m.sha256}${m.asks ? ". It asks a person for some calls: set approvers in stetApproval" : ""}`);
  const to = flags.get("--to");
  if (cmd === "export") {
    if (!to) fail("export needs --to FOLDER");
    if (existsSync(to) && readdirSync(to).length > 0) fail(`${to} is not empty`);
  }
  const s = await store();
  try {
    if (cmd === "export") {
      // The private key stays out of the copy: who checks the log needs the public key only.
      await s.run(m.agent, (root) => cpSync(root, resolve(to!), { recursive: true, filter: (f) => !/[\\/]\.stet[\\/]keys[\\/](private\.pem|sum\.key)$/.test(f) }));
      writeFileSync(join(resolve(to!), "mandate.json"), m.bytes);
      console.log(`The receipts of ${m.agent} are in ${to}. Check them: npx @stetdev/stet receipts verify --root ${to}`);
    } else if (cmd === "stop") {
      await s.run(m.agent, (root) => stopAgent(root, flags.get("--reason") ?? "stopped with stet-eve stop"));
      console.log(`${m.agent} is stopped: each call that Stet checks is denied`);
    } else {
      const r = await s.run(m.agent, (root) => resumeAgent(root));
      console.log(r.was_stopped ? `${m.agent} can work again` : `${m.agent} was not stopped`);
    }
  } finally {
    await s.close();
  }
}

main().catch((e) => fail((e as Error).message));
