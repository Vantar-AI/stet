import { afterAll, expect, setSystemTime, test as run } from "bun:test";
import pg from "pg";
import { generateKeyPairSync } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { approveCall, checkCall, endCall, postgresStore, readMandate } from "../engine";

// docker run -d -e POSTGRES_PASSWORD=t -p 55432:5432 postgres:17-alpine
// TEST_PG=postgres://postgres:t@127.0.0.1:55432/postgres npm test
const url = process.env.TEST_PG ?? "";
const test = url ? run : run.skip;
const KEY = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const admin = new pg.Pool({ connectionString: url });
afterAll(() => admin.end());
let n = 0;
const make = (over: object = {}) => ({
  v: 1, type: "stet-mandate", agent: `agent:example.com/t${Date.now()}-${n++}`, signed_by: "person:o@example.com", actions: ["pay_invoice"],
  limits: [{ action: "pay_invoice", max_per_action: "1000.00", max_per_day: "20000.00", currency: "EUR", ...over }],
  tool_map: { pay: { action: "pay_invoice", amount_arg: "amount", currency_arg: "currency" } }, expires: "2099-12-31",
});
const args = (invoice: string) => ({ amount: "1000.00", currency: "EUR", invoice });
const store = (o?: object) => postgresStore(new pg.Pool({ connectionString: url, max: 4 }) as never, KEY, o);
const workers = (mandate: object, lists: object[][], more: object = {}) => Promise.all(lists.map(async (calls) => {
  const p = Bun.spawn(["bun", join(import.meta.dir, "worker.ts"), JSON.stringify({ mandate, calls, ...more })], { env: { ...process.env, TEST_PG: url, TEST_KEY: KEY }, stderr: "inherit" });
  return JSON.parse(await new Response(p.stdout).text()) as string[];
}));
const verify = async (agent: string) => {
  const s = store();
  const to = mkdtempSync(join(tmpdir(), "stet-out-"));
  await s.run(agent, (r) => cpSync(r, to, { recursive: true }));
  await s.close();
  const p = Bun.spawnSync(["bun", join(import.meta.dir, "../../../src/main.ts"), "receipts", "verify", "--json", "--root", to]);
  return { code: p.exitCode, count: JSON.parse(p.stdout.toString()).count as number };
};

test("4 copies, 25 payments at once, limit 20: 20 run, one good log", async () => {
  const m = make();
  const lists = [0, 1, 2, 3].map((w) => Array.from({ length: w === 3 ? 7 : 6 }, (_, i) => ({ key: `${w}-${i}`, args: args(`R-${w}-${i}`) })));
  const all = (await workers(m, lists)).flat();
  expect(all.length).toBe(25);
  expect(all.filter((x) => x === "allow").length).toBe(20);
  const v = await verify(m.agent);
  expect(v).toEqual({ code: 0, count: 25 });
}, 60_000);

test("4 copies pay one invoice at once: one runs", async () => {
  const m = make({ once_by: ["invoice"] });
  const all = (await workers(m, [0, 1, 2, 3].map((w) => [{ key: `${w}`, args: args("R-1") }]))).flat();
  expect(all.filter((x) => x === "allow").length).toBe(1);
}, 60_000);

test("a copy that dies in the middle: its payments count", async () => {
  const m = make({ max_per_day: "2000.00" });
  expect((await workers(m, [[{ key: "a", args: args("1") }, { key: "b", args: args("2") }]], { crash: true })).flat()).toEqual(["allow", "allow"]);
  expect((await workers(m, [[{ key: "c", args: args("3") }]])).flat()).toEqual(["deny"]);
}, 60_000);

test("an error inside, and a lost commit: nothing is kept, the next call works", async () => {
  const m = make();
  const mandate = readMandate(m);
  let lose = false;
  const real = new pg.Pool({ connectionString: url, max: 2 });
  const s = postgresStore({
    end: () => real.end(),
    async connect() {
      const c = await real.connect();
      return { release: (e?: Error | boolean) => c.release(e), on: c.on.bind(c), removeListener: c.removeListener.bind(c), query: (t: string, v?: unknown[]) => (lose && t === "commit" ? c.query("rollback").then(() => Promise.reject(new Error("connection lost"))) : c.query(t, v as never)) } as never;
    },
  }, KEY);
  const call = (k: string) => ({ callKey: `${m.agent} ${k}`, tool: "pay", args: args(k) });
  await expect(s.run(m.agent, (r) => { checkCall(r, mandate, call("err-a")); throw new Error("boom"); })).rejects.toThrow("boom");
  lose = true;
  await expect(s.run(m.agent, (r) => checkCall(r, mandate, call("err-b")))).rejects.toThrow("connection lost");
  lose = false;
  expect(await s.agentOf(`${m.agent} err-a`)).toBeUndefined();
  expect(await s.agentOf(`${m.agent} err-b`)).toBeUndefined();
  expect((await s.run(m.agent, (r) => checkCall(r, mandate, call("c")))).decision).toBe("allow");
  expect(await s.agentOf(`${m.agent} c`)).toBe(m.agent);
  // The same for a call that writes a receipt: the lost line must not block the next one.
  const big = { ...call("d"), args: { ...args("d"), amount: "9999.00" } };
  lose = true;
  await expect(s.run(m.agent, (r) => checkCall(r, mandate, big))).rejects.toThrow("connection lost");
  lose = false;
  expect((await s.run(m.agent, (r) => checkCall(r, mandate, big))).why).toContain("limit");
  await s.run(m.agent, (r) => endCall(r, m.agent, `${m.agent} c`, "ok"));
  await s.close();
  expect(await verify(m.agent)).toEqual({ code: 0, count: 2 });
}, 60_000);

test("no key in the database", async () => {
  const m = make();
  const s = store();
  await s.run(m.agent, (r) => checkCall(r, readMandate(m), { callKey: "k", tool: "pay", args: args("1") }));
  await s.close();
  const { rows } = await admin.query("select path, content from stet_eve_files where agent = $1", [m.agent]);
  expect(rows.some((r) => /key/i.test(r.path) || /PRIVATE/.test(r.content ?? ""))).toBe(false);
});

test("a removed line in the database stops the agent", async () => {
  const m = make();
  const s = store();
  const mandate = readMandate(m);
  for (const k of ["a", "b"]) { await s.run(m.agent, (r) => checkCall(r, mandate, { callKey: k, tool: "pay", args: args(k) })); await s.run(m.agent, (r) => endCall(r, m.agent, k, "ok")); }
  await s.close();
  await admin.query("delete from stet_eve_lines where agent = $1 and n = 0", [m.agent]);
  const t = store();
  await expect(t.run(m.agent, () => 1)).rejects.toThrow("missing");
  await t.close();
});

test("another copy holds the lock too long: an error, not a call", async () => {
  const m = make();
  const s = store({ lockTimeoutMs: 200 });
  await s.run(m.agent, () => 1);
  const c = await admin.connect();
  await c.query("begin");
  await c.query("select 1 from stet_eve_agents where agent = $1 for update", [m.agent]);
  await expect(s.run(m.agent, () => 1)).rejects.toThrow();
  await c.query("rollback");
  c.release();
  await s.close();
});

test("a stop reaches the other copies", async () => {
  const { stopAgent, resumeAgent } = await import("../../../src/killswitch");
  const m = make();
  const mandate = readMandate(m);
  const [a, b] = [store(), store()];
  const pay = (s: typeof a, k: string) => s.run(m.agent, (r) => checkCall(r, mandate, { callKey: `${m.agent} ${k}`, tool: "pay", args: args(k) })).then((x) => (x.decision === "deny" ? `deny ${x.why}` : x.decision));
  expect(await pay(b, "1")).toBe("allow");
  await a.run(m.agent, (r) => stopAgent(r, "test"));
  expect(await pay(b, "2")).toStartWith("deny");
  await a.run(m.agent, (r) => resumeAgent(r));
  expect(await pay(b, "3")).toBe("allow");
  await a.close();
  await b.close();
});

test("a cold copy reads a log of 10,000 receipts", async () => {
  const m = make({ max_per_day: "99999999.00" });
  const mandate = readMandate(m);
  const s = store();
  // In parts: one transaction may take 15 seconds, also on a slow computer.
  for (let part = 0; part < 20; part++) await s.run(m.agent, (r) => {
    for (let i = 0; i < 500; i++) require("../../../src/act").recordAction(r, { agent: m.agent, tool: "x", action: "read", outcome: "ok", decision: "allow" });
  });
  await s.close();
  const t = store();
  const t0 = performance.now();
  await t.run(m.agent, (r) => checkCall(r, mandate, { callKey: `${m.agent} 1`, tool: "pay", args: args("1") }));
  const cold = performance.now() - t0;
  const t1 = performance.now();
  await t.run(m.agent, (r) => checkCall(r, mandate, { callKey: `${m.agent} 2`, tool: "pay", args: args("2") }));
  console.log(`cold ${Math.round(cold)} ms, warm ${Math.round(performance.now() - t1)} ms`);
  expect(cold).toBeLessThan(5000);
  await t.close();
}, 100_000);

test("old marks of deleted files are forgotten, and an old copy still sees the truth", async () => {
  const m = make({ max_per_day: "99999999.00" });
  const mandate = readMandate(m);
  const [old, busy] = [store(), store()];
  await old.run(m.agent, (r) => checkCall(r, mandate, { callKey: `${m.agent} first`, tool: "pay", args: args("0") }));
  await busy.run(m.agent, (r) => endCall(r, m.agent, `${m.agent} first`, "ok"));
  for (let i = 0; i < 510; i++) {
    await busy.run(m.agent, (r) => checkCall(r, mandate, { callKey: `${m.agent} ${i}`, tool: "pay", args: args(`${i}`) }));
    await busy.run(m.agent, (r) => endCall(r, m.agent, `${m.agent} ${i}`, "ok"));
  }
  const { rows } = await admin.query("select count(*)::int as n from stet_eve_files where agent = $1 and content is null", [m.agent]);
  expect(rows[0].n).toBeLessThan(1100);
  expect(await old.run(m.agent, (r) => endCall(r, m.agent, `${m.agent} first`, "ok"))).toBe(false);
  await old.close();
  await busy.close();
  expect(await verify(m.agent)).toEqual({ code: 0, count: 511 });
}, 60_000);

const other = () => generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const pays = (s: ReturnType<typeof store>, m: ReturnType<typeof make>, k: string, a = args(k)) => s.run(m.agent, (r) => checkCall(r, readMandate(m), { callKey: `${m.agent} ${k}`, tool: "pay", args: a }));

test("F2: a connection that breaks while it waits is an error of that call, not the end of the process", async () => {
  const m = make(), s = store();
  await s.run(m.agent, () => 1);
  const c = await admin.connect();
  await c.query("begin");
  await c.query("select 1 from stet_eve_agents where agent = $1 for update", [m.agent]);
  const waits = s.run(m.agent, () => 1).then(() => "ran", (e) => `error ${e.message}`);
  await Bun.sleep(200);
  await admin.query("select pg_terminate_backend(pid) from pg_stat_activity where wait_event_type = 'Lock' and query like '%stet_eve_agents where agent = $1 for update%' and pid <> pg_backend_pid()");
  expect(await waits).toStartWith("error");
  await c.query("rollback");
  c.release();
  expect(await s.run(m.agent, () => "ran")).toBe("ran");
  await s.close();
});

test("F3: files that vanish from the temporary folder are read again, not deleted for all", async () => {
  const { stopAgent, resumeAgent } = await import("../../../src/killswitch");
  const m = make({ max_per_day: "2000.00" }), s = store();
  let root = "";
  for (const k of ["1", "2"]) expect((await pays(s, m, k)).decision).toBe("allow");
  await s.run(m.agent, (r) => { root = r; });
  rmSync(join(root, ".stet"), { recursive: true });
  expect((await pays(s, m, "3")).decision).toBe("deny");
  await s.run(m.agent, (r) => { root = r; stopAgent(r, "test"); });
  rmSync(join(root, ".stet/agent"), { recursive: true });
  expect((await pays(s, m, "4")).why).toContain("stop");
  await s.run(m.agent, (r) => { resumeAgent(r); });
  await s.close();
});

test("F6: another key is refused", async () => {
  const m = make(), s = store();
  await pays(s, m, "1");
  const t = postgresStore(new pg.Pool({ connectionString: url, max: 1 }) as never, other());
  await expect(t.run(m.agent, () => 1)).rejects.toThrow("STET_KEY");
  await t.close();
  await s.close();
});

test("F8: another copy does the check after the approval", async () => {
  const m = make({ once_by: ["invoice"] }), [a, b] = [store(), store()];
  expect((await pays(a, m, "1", args("R-1"))).decision).toBe("allow");
  await Bun.sleep(20);
  expect((await pays(a, m, "2", args("R-1"))).decision).toBe("ask");
  await Bun.sleep(20);
  await b.run(m.agent, (r) => approveCall(r, `${m.agent} 2`, "person:anna@example.com"));
  expect((await pays(b, m, "2", args("R-1"))).decision).toBe("ask"); // runs
  await a.close();
  await b.close();
});

test("F13: the newest receipt is gone from the database: an error", async () => {
  const m = make(), s = store();
  for (const k of ["1", "2"]) { await pays(s, m, k); await s.run(m.agent, (r) => endCall(r, m.agent, `${m.agent} ${k}`, "ok")); }
  await s.close();
  await admin.query("delete from stet_eve_lines where agent = $1 and n = 1", [m.agent]);
  const t = store();
  await expect(t.run(m.agent, () => 1)).rejects.toThrow("missing");
  await t.close();
});

test("F17, N6: the secret files are on the disk only during the work, and the folder goes at the end", async () => {
  const m = make(), s = store();
  let root = "", during: string[] = [];
  await s.run(m.agent, (r) => { root = r; during = readdirSync(join(r, ".stet/keys")); });
  expect(during).toContain("private.pem");
  expect(readdirSync(join(root, ".stet/keys"))).toEqual(["public.pem"]);
  await s.run(m.agent, () => { throw new Error("x"); }).catch(() => {});
  expect(existsSync(root)).toBe(false);
  await s.run(m.agent, (r) => { root = r; });
  await s.close();
  expect(existsSync(root)).toBe(false);
});

test("F17: a process that ends without close() removes its folder", async () => {
  const m = make();
  const code = `const { postgresStore } = await import(${JSON.stringify(join(import.meta.dir, "../engine"))}); const pg = (await import("pg")).default;
    const s = postgresStore(new pg.Pool({ connectionString: process.env.TEST_PG }), process.env.TEST_KEY); await s.run(${JSON.stringify(m.agent)}, (r) => console.log(r)); process.exit(0)`;
  const p = Bun.spawnSync(["bun", "-e", code], { cwd: import.meta.dir, env: { ...process.env, TEST_KEY: KEY } });
  const root = p.stdout.toString().trim();
  expect(root).toContain("stet-eve-");
  expect(existsSync(root)).toBe(false);
});

test("F3: a log that became shorter on this computer is read again", async () => {
  const m = make({ max_per_day: "2000.00" }), s = store();
  let root = "";
  for (const k of ["1", "2"]) { await pays(s, m, k); await s.run(m.agent, (r) => { root = r; endCall(r, m.agent, `${m.agent} ${k}`, "ok"); }); }
  const dir = join(root, ".stet/receipts"), log = join(dir, readdirSync(dir).find((f) => f.endsWith(".jsonl"))!);
  writeFileSync(log, `${readFileSync(log, "utf8").split("\n")[0]}\n`);
  expect((await pays(s, m, "3")).decision).toBe("deny");
  await s.close();
  expect((await verify(m.agent)).count).toBe(3);
});

test("F12, N7: a clock that is wrong is an error, and a small difference does not change the order", async () => {
  const m = make(), s = store();
  await s.run(m.agent, () => 1);
  for (const ms of [-60_000, 60_000, 3000]) {
    setSystemTime(new Date(Date.now() + ms));
    await expect(s.run(m.agent, () => 1)).rejects.toThrow("clock");
    setSystemTime();
  }
  // Another copy, 300 ms ahead, wrote last: this one waits until its own time is later.
  await admin.query("update stet_eve_agents set at = $2 where agent = $1", [m.agent, Date.now() + 300]);
  const { rows } = await admin.query("select at from stet_eve_agents where agent = $1", [m.agent]);
  expect(await s.run(m.agent, () => Date.now())).toBeGreaterThan(Number(rows[0].at));
  await pays(s, m, "1");
  const after = await admin.query("select at from stet_eve_agents where agent = $1", [m.agent]);
  expect(Number(after.rows[0].at)).toBeGreaterThan(Number(rows[0].at));
  await admin.query("update stet_eve_agents set at = $2 where agent = $1", [m.agent, Date.now() + 60_000]);
  await expect(s.run(m.agent, () => 1)).rejects.toThrow("clock of this computer went back");
  // A clock that jumps ahead during the work does not stop the others.
  await admin.query("update stet_eve_agents set at = 0 where agent = $1", [m.agent]);
  await s.run(m.agent, (r) => { setSystemTime(new Date(Date.now() + 3600_000)); checkCall(r, readMandate(m), { callKey: "jump", tool: "pay", args: args("J") }); });
  setSystemTime();
  const jump = await admin.query("select at from stet_eve_agents where agent = $1", [m.agent]);
  expect(Number(jump.rows[0].at)).toBeLessThan(Date.now() + 1000);
  await s.close();
}, 20_000);

test("F14, F15: each transaction has its own limits, also when the database has other defaults", async () => {
  const m = make();
  const seen: Record<string, string>[] = [];
  const pool = new pg.Pool({ connectionString: url, max: 1, options: "-c default_transaction_isolation=serializable" });
  const connect = pool.connect.bind(pool);
  (pool as unknown as { connect: unknown }).connect = async () => {
    const c = await connect() as unknown as { query: (t: string, v?: unknown[]) => Promise<{ rows: Record<string, string>[] }>; seen?: true };
    if (c.seen) return c;
    c.seen = true;
    const query = c.query.bind(c);
    c.query = async (t, v) => {
      if (t === "commit") seen.push((await query("select current_setting('transaction_isolation') as iso, current_setting('idle_in_transaction_session_timeout') as idle, current_setting('lock_timeout') as lock")).rows[0]!);
      return query(t, v);
    };
    return c;
  };
  const s = postgresStore(pool as never, KEY);
  await s.run(m.agent, () => 1);
  await s.close();
  expect(seen.at(-1)).toEqual({ idle: "15s", iso: "read committed", lock: "10s" });
});
