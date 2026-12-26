// Group 4, part A: a call under a daily limit is reserved in the folder before it goes out, so a crash, a second
// gateway or a client that goes away does not lower the sum. A left or planted file blocks loudly, never for good.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { checkAction, loadMandateBytes, recordAction, reserveSpend } from "../src/act";
import { computerId } from "../src/spend";
import { buildRequest, selfDeclare } from "../src/agentcert";
import { stateDir } from "../src/anchor";
import { Gateway, ProxySession } from "../src/gateway";
import { readReceipts } from "../src/receipts";
import { addDays, today } from "../src/spec";

const AGENT = "agent:acme.com/bot";
const ID = "00000000-0000-4000-8000-000000000001";
const mandate = (o: object = {}) => ({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "refund"], limits: [{ action: "refund", max_per_day: "200", currency: "USD" }], tool_map: { rf: { action: "refund", amount_arg: "a", currency_arg: "c" } }, signed_by: "person:jane@acme.com", ...o });
let tmp: string;
beforeEach(() => {
  process.env.STET_TEST = "1";
  tmp = mkdtempSync(join(tmpdir(), "stet-spend-"));
  writeFileSync(join(tmp, "m.json"), JSON.stringify(mandate()));
  writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "m.json") }))));
});
afterEach(() => {
  delete process.env.STET_TODAY;
  if (existsSync(join(tmp, ".stet"))) chmodSync(join(tmp, ".stet"), 0o755);
  rmSync(tmp, { recursive: true, force: true });
});

const dir = () => join(tmp, ".stet", "spend");
const files = () => (existsSync(dir()) ? readdirSync(dir()).filter((f) => f.endsWith(".json")) : []);
const plant = (day: string, body: unknown, id = ID) => {
  mkdirSync(dir(), { recursive: true });
  const f = join(dir(), `${day}.${id}.json`);
  writeFileSync(f, typeof body === "string" ? body : JSON.stringify(body));
  return f;
};
const reservation = (o: object = {}) => ({ v: 1, type: "stet-reservation", agent: AGENT, action: "refund", amount: "150", currency: "USD", started_at: new Date().toISOString(), by: "gateway", ...o });

let sent = 0;
beforeEach(() => void (sent = 0));
const open = (observe = false) => Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), observe, log: () => {} });
type G = Awaited<ReturnType<typeof open>>;
const text = (r: unknown) => ((r as { result?: { content?: { text: string }[] } }).result?.content?.[0]?.text ?? JSON.stringify(r)) as string;
let order = 0; // each call is another one: the same one again waits for a person (since 0.28, payments-together.test.ts)
const pay = async (g: G, a: string, wait?: Promise<unknown>, result: object = { content: [{ type: "text", text: "done" }] }) =>
  text(await g.call(1, { name: "rf", arguments: { a, c: "USD", order: String(order++) } }, async () => {
    sent++;
    await wait;
    return { jsonrpc: "2.0", id: 1, result: result as Record<string, unknown> };
  }));
const never = new Promise(() => {});

test("a call without an answer counts for the next gateway on the folder, until its file is removed or the day ends", async () => {
  void pay(await open(), "200", never);
  await Bun.sleep(50);
  expect(sent).toBe(1);
  expect(files()).toHaveLength(1);
  expect(JSON.parse(readFileSync(join(dir(), files()[0]!), "utf8"))).toMatchObject({ by: "gateway", pid: process.pid, host: computerId() });
  const g2 = await open();
  const no = await pay(g2, "1");
  expect(no).toContain("mandate_deny");
  expect(no).toContain(files()[0]!);
  expect(no).toContain("not for an agent");
  expect(no).toContain("midnight UTC");
  expect(sent).toBe(1);
  rmSync(join(dir(), files()[0]!));
  expect(await pay(g2, "1")).toBe("done");
});

test("G8-006: a denial names the calls with outcome unknown that count, the end of the day and the way out", () => {
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  const ids = ["60", "60", "60"].map((amount) => recordAction(tmp, { agent: AGENT, tool: "rf", action: "refund", amount, currency: "USD", decision: "allow", outcome: "unknown" }).id);
  recordAction(tmp, { agent: AGENT, tool: "rf", action: "refund", amount: "1", currency: "USD", decision: "allow", outcome: "ok" });
  const why = reserveSpend(tmp, [{ m }], { agent: AGENT, action: "refund", amount: "30", currency: "USD", decision: "allow", by: "act check", started_at: new Date().toISOString() }).why!;
  expect(why).toContain("211 USD today would be over the daily limit of 200");
  expect(why).toContain("The sum has 180 USD of 3 calls with outcome unknown");
  for (const id of ids) expect(why).toContain(id);
  expect(why).toContain("midnight UTC");
  expect(why).toContain('failed_outcome="error"');
  expect(why).not.toContain("no receipt yet");
});

test("the hint about the Python hooks stands only in a denial with receipts that the gateway did not write", async () => {
  const m = loadMandateBytes(join(tmp, "m.json")).doc;
  const record = (checkedBy?: "gateway") => recordAction(tmp, { agent: AGENT, tool: "rf", action: "refund", amount: "90", currency: "USD", decision: "allow", outcome: "unknown", checkedBy });
  const why = () => reserveSpend(tmp, [{ m }], { agent: AGENT, action: "refund", amount: "150", currency: "USD", decision: "allow", by: "gateway", started_at: new Date().toISOString() }).why!;
  record("gateway");
  expect(why()).toContain("1 call with outcome unknown");
  expect(why()).toContain("look what it did before the call is made again");
  expect(why()).not.toMatch(/failed_outcome|Python/);
  record();
  expect(why()).toContain('When Stet\'s Python hooks wrote the receipt: failed_outcome="error"');
});

test("two gateways on one folder at the same moment: together they stay under the limit", async () => {
  const gs = await Promise.all([open(), open(), open()]);
  let go!: () => void;
  const wait = new Promise<void>((r) => (go = r));
  const all = Promise.all(gs.map((g) => pay(g, "100", wait)));
  await Bun.sleep(150);
  go();
  expect((await all).filter((t) => t === "done")).toHaveLength(2);
  expect(sent).toBe(2);
  expect(files()).toHaveLength(0);
});

test("a call with a receipt leaves no file and counts once; a tool error gives its amount back", async () => {
  const [a, b] = [await open(), await open()];
  expect(await pay(a, "100")).toBe("done");
  expect(files()).toHaveLength(0);
  await pay(b, "100", undefined, { isError: true, content: [{ type: "text", text: "no" }] });
  expect(files()).toHaveLength(0);
  expect(await pay(b, "100")).toBe("done");
  expect(await pay(a, "0.01")).toContain("over the daily limit");
  // a running call of the other gateway is not kept in this gateway's own sum when it ends with an error
  rmSync(join(tmp, ".stet", "receipts"), { recursive: true });
});

test("another gateway's call that ends with an error does not stay in this gateway's sum", async () => {
  const [a, b] = [await open(), await open()];
  let go!: () => void;
  const wait = new Promise<void>((r) => (go = r));
  const first = pay(a, "200", wait, { isError: true, content: [{ type: "text", text: "no" }] });
  await Bun.sleep(50);
  expect(await pay(b, "50")).toContain("over the daily limit");
  go();
  await first;
  expect(await pay(b, "50")).toBe("done");
});

test("the receipt cannot be written: the file stays and the amount still counts after a restart", async () => {
  const g = await open();
  const rd = join(tmp, ".stet", "receipts");
  mkdirSync(rd, { recursive: true });
  await pay(g, "1");
  const f = join(rd, readdirSync(rd).find((x) => x.endsWith(".jsonl"))!);
  const res = pay(g, "150", Bun.sleep(80));
  await Bun.sleep(30);
  chmodSync(f, 0o444);
  await res;
  chmodSync(f, 0o644);
  expect(files()).toHaveLength(1);
  expect(await pay(await open(), "100")).toContain("over the daily limit");
});

test("a lost receipt and a second writer of the log: both amounts count", async () => {
  const g = await open();
  await pay(g, "1");
  const f = join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).find((x) => x.endsWith(".jsonl"))!);
  const res = pay(g, "100", Bun.sleep(80));
  await Bun.sleep(30);
  chmodSync(f, 0o444);
  await res;
  chmodSync(f, 0o644);
  recordAction(tmp, { agent: AGENT, action: "refund", amount: "50", currency: "USD", outcome: "ok", decision: "allow" });
  await pay(g, "1"); // the denial that writes a receipt again
  expect(await pay(g, "50")).toContain("201 USD today would be over the daily limit");
  expect(await pay(g, "49")).toBe("done");
});

test("nothing goes out when the call cannot be reserved: read-only folder, a link, a file in the place of the folder", async () => {
  const g = await open();
  expect(await pay(g, "1")).toBe("done");
  rmSync(dir(), { recursive: true, force: true });
  const cases: [() => void, () => void][] = [
    [() => symlinkSync(tmpdir(), dir()), () => rmSync(dir())],
    [() => writeFileSync(dir(), "x"), () => rmSync(dir())],
    [() => (mkdirSync(dir()), chmodSync(dir(), 0o555)), () => (chmodSync(dir(), 0o755), rmSync(dir(), { recursive: true }))],
  ];
  for (const [make, undo] of cases) {
    make();
    const r = await pay(g, "1");
    expect(r).toContain("Blocked by stet gateway");
    expect(r).toContain(join(".stet", "spend"));
    expect(sent).toBe(1);
    undo();
  }
  expect(await pay(g, "1")).toBe("done");
});

test("a planted file only blocks, names itself, and never lowers a sum or lasts longer than its day", async () => {
  const g = await open();
  for (const bad of ["{", "[]", "null", reservation({ amount: "-500" }), reservation({ amount: "1e3" }), reservation({ amount: 5 }), reservation({ type: "x" }), reservation({ started_at: "x" }), { ...reservation(), extra: 1 }, "x".repeat(100_000)]) {
    const f = plant(today(), bad);
    const r = await pay(g, "1");
    expect(r).toContain("mandate_deny");
    expect(r).toContain(f);
    expect(r).toContain("delete it");
    rmSync(f);
  }
  const link = join(dir(), `${today()}.${ID}.json`);
  symlinkSync("/etc/hosts", link);
  expect(await pay(g, "1")).toContain(link);
  rmSync(link);
  expect(sent).toBe(0);
  // other days, other names, other actions and currencies: no effect
  plant(addDays(today(), -1), "{");
  plant(addDays(today(), 1), "{", ID.replace("1", "2"));
  plant("x", "{");
  plant(today(), reservation({ action: "answer", amount: "9999" }), ID.replace(/1$/, "3"));
  plant(today(), reservation({ currency: "EUR", amount: "9999" }), ID.replace(/1$/, "4"));
  writeFileSync(join(dir(), ".DS_Store"), "x");
  expect(await pay(g, "1")).toBe("done");
  // a foreign amount blocks this action today, with its file name
  const f = plant(today(), reservation({ amount: "999999" }));
  expect(await pay(g, "1")).toContain(f);
});

test("G4-006 midnight UTC: a call that may still run counts on the day it started and on the next one, for 24 hours", async () => {
  const g = await open();
  const y = addDays(today(), -1);
  const h = 3600_000;
  const gone = Bun.spawnSync(["true"]).pid;
  const here = { host: computerId(), pid: process.ppid }; // a process of this computer that runs
  for (const [name, hours, who, counts] of [
    ["10 minutes ago", 1 / 6, {}, true],
    ["7 hours ago, its hook may still run", 7, { by: "act check" }, true],
    ["7 hours ago, its gateway runs", 7, here, true],
    ["7 hours ago, its gateway is gone: no receipt will come", 7, { ...here, pid: gone }, false],
    ["7 hours ago, an earlier process with this pid", 7, { ...here, pid: process.pid }, false],
    ["7 hours ago, on another computer", 7, { host: "other", pid: gone }, true],
    ["longer than a call may run", 24.1, here, false],
  ] as const) {
    const f = plant(y, reservation({ started_at: new Date(Date.now() - hours * h).toISOString(), ...who }));
    const t = await pay(g, "60");
    expect([name, t.includes("over the daily limit")]).toEqual([name, counts]);
    rmSync(f, { force: true });
  }
});

test("G4-014: a process is gone only when it ran in this pid namespace since this start of the computer; else its call counts for 24 hours", () => {
  const link = (ns: string) => (p: string) => (p === "/proc/self/ns/pid" ? ns : "");
  const read = (boot: string) => (p: string) => (p === "/proc/sys/kernel/random/boot_id" ? `${boot}\n` : "");
  const no = () => {
    throw new Error("ENOENT");
  };
  const a = computerId("linux", read("b1"), link("pid:[1]"));
  expect(a).toBe(computerId("linux", read("b1"), link("pid:[1]")));
  expect(a).toContain(hostname());
  // Two containers with one host name on one folder, a second machine, a start of the computer in between.
  expect(computerId("linux", read("b1"), link("pid:[2]"))).not.toBe(a);
  expect(computerId("linux", read("b2"), link("pid:[1]"))).not.toBe(a);
  expect(computerId("linux", no, link("pid:[1]"))).toBeUndefined();
  expect(computerId("linux", read("b1"), no)).toBeUndefined();
  expect(computerId("linux", read(""), link("pid:[1]"))).toBeUndefined();
  expect(computerId("darwin", no, no)).toBe(hostname());
});

test("G4-014: a reservation from another pid namespace, or with no computer, counts after midnight although its pid is unknown here", async () => {
  const g = await open();
  const gone = Bun.spawnSync(["true"]).pid;
  for (const host of [`${hostname()} b1 pid:[7]`, undefined]) {
    const f = plant(addDays(today(), -1), reservation({ started_at: new Date(Date.now() - 7 * 3600_000).toISOString(), pid: gone, ...(host ? { host } : {}) }));
    expect(await pay(g, "60")).toContain("over the daily limit");
    rmSync(f, { force: true });
  }
});

test("clock set back: a call of this day still counts, one of a later day waits for its day and is not lost", async () => {
  const g = await open();
  const later = plant(addDays(today(), 1), reservation({ started_at: new Date(Date.now() + 24 * 3600_000).toISOString() }));
  expect(await pay(g, "1")).toBe("done");
  expect(existsSync(later)).toBe(true);
  plant(today(), reservation({ started_at: new Date(Date.now() + 2 * 3600_000).toISOString() })); // two hours ahead of the clock now
  expect(await pay(g, "100")).toContain("over the daily limit");
});

test("files of older days are removed by the next call; a full folder is a denial that names it", async () => {
  const g = await open();
  const old = plant(addDays(today(), -5), reservation());
  expect(await pay(g, "1")).toBe("done");
  expect(existsSync(old)).toBe(false);
  for (let i = 0; i <= 10_000; i++) writeFileSync(join(dir(), `${today()}.00000000-0000-4000-8000-${String(i).padStart(12, "0")}.json`), "{}");
  const r = await pay(g, "1");
  expect(r).toContain("mandate_deny");
  expect(r).toContain(dir());
}, 30_000);

test("no daily limit, amount zero, or observe mode: no file is made", async () => {
  await pay(await open(true), "9000", (async () => expect(files()).toHaveLength(0))());
  const g = await open();
  writeFileSync(join(tmp, "m2.json"), JSON.stringify(mandate({ limits: [{ action: "refund", max_per_action: "200", currency: "USD" }] })));
  expect(existsSync(dir())).toBe(false);
  const m = loadMandateBytes(join(tmp, "m2.json"));
  expect(reserveSpend(tmp, [{ m: m.doc }], { agent: AGENT, action: "refund", amount: "5", currency: "USD", decision: "allow", started_at: new Date().toISOString(), by: "gateway" })).toEqual({});
  await pay(g, "0", (async () => expect(files()).toHaveLength(0))());
});

test("one sum: stet act check sees the open calls too", async () => {
  void pay(await open(), "150", never);
  await Bun.sleep(50);
  const r = checkAction(tmp, { action: "refund", amount: "100", currency: "USD" }, join(tmp, "m.json"));
  expect(r.decision).toBe("deny");
  expect(r.why).toContain(files()[0]!);
  expect(checkAction(tmp, { action: "refund", amount: "50", currency: "USD" }, join(tmp, "m.json"))).toMatchObject({ decision: "allow", spent_today: "150" });
  recordAction(tmp, { agent: AGENT, action: "refund", amount: "50", currency: "USD", outcome: "ok", decision: "allow" });
  expect(checkAction(tmp, { action: "refund", amount: "1", currency: "USD" }, join(tmp, "m.json")).decision).toBe("deny");
});

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const FAKE = join(import.meta.dir, "..", "examples", "gateway", "fake-upstream.ts");
for (const rt of ["bun", "node"]) {
  test(`${rt}: a client that closes stdout and stderr during a call does not crash the gateway: the call has its receipt`, async () => {
    let cli = [rt, CLI];
    if (rt === "node") {
      const b = await Bun.build({ entrypoints: [CLI], target: "node" });
      writeFileSync(join(tmp, "cli.mjs"), (await b.outputs[0]!.text()).replace("#!/usr/bin/env bun", "#!/usr/bin/env node"));
      cli = ["node", join(tmp, "cli.mjs")];
    }
    writeFileSync(join(tmp, "m.json"), JSON.stringify(mandate({ tool_map: { issue_refund: { action: "refund", amount_arg: "amount", currency_arg: "currency" } } })));
    writeFileSync(join(tmp, "cert.json"), JSON.stringify(selfDeclare(tmp, buildRequest(tmp, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "m.json") }))));
    // python3: it can really close its end of both pipes
    const py = `
import subprocess, json, sys, time, os
a = json.loads(sys.argv[1])
g = subprocess.Popen(a, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ, FAKE_SLOW_MS="700"))
def say(o):
  g.stdin.write((json.dumps({"jsonrpc": "2.0", **o}) + "\\n").encode()); g.stdin.flush()
say({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}})
g.stdout.readline()
say({"method": "notifications/initialized"})
say({"id": 2, "method": "tools/call", "params": {"name": "issue_refund", "arguments": {"order": "1", "amount": "150", "currency": "USD"}}})
time.sleep(0.4)
g.stdout.close(); g.stderr.close()
try:
  say({"id": 3, "method": "ping"}); say({"id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
except BrokenPipeError: pass
print(g.wait(15))
`;
    const args = [...cli, "gateway", "--root", tmp, "--upstream-cmd", `bun ${FAKE}`, "--mandate", join(tmp, "m.json"), "--cert", join(tmp, "cert.json"), "--allow-self-declared"];
    const p = Bun.spawn(["python3", "-I", "-c", py, JSON.stringify(args)], { stdout: "pipe", stderr: "pipe" });
    expect((await new Response(p.stdout).text()).trim()).toBe("0");
    expect(readReceipts(tmp).map((r) => r.receipt).find((r) => r.action === "refund")).toMatchObject({ amount: "150", outcome: "unknown" });
    expect(files()).toHaveLength(0);
  }, 30_000);
}

test("a client that sends many calls and goes away: only the call that went upstream counts", async () => {
  const g = await open();
  const pipe = () => ({ sent: [] as Record<string, unknown>[], onmessage: undefined as ((m: unknown) => void) | undefined, onclose: undefined as (() => void) | undefined, async start() {}, async close() {}, async send(m: Record<string, unknown>) { this.sent.push(m); } });
  const [down, up] = [pipe(), pipe()];
  const s = new ProxySession(g, down as never, up as never);
  await s.start();
  for (let id = 1; id <= 20; id++) down.onmessage!({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "rf", arguments: { a: "10", c: "USD" } } });
  for (let i = 0; i < 100 && !up.sent.length; i++) await Bun.sleep(5);
  down.onclose!();
  for (let i = 0; i < 200 && readReceipts(tmp).length < 20; i++) await Bun.sleep(10);
  expect(up.sent).toHaveLength(1);
  const outcomes = readReceipts(tmp).map((r) => r.receipt.outcome);
  expect(outcomes.filter((o) => o === "unknown")).toHaveLength(1);
  expect(files()).toEqual([]);
  expect(await pay(g, "190")).toBe("done");
});

test("F38: observe mode goes on without receipts, and says so in the log", async () => {
  const lines: string[] = [];
  const g = await Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), observe: true, log: (l) => lines.push(l) });
  await pay(g, "1");
  const f = join(tmp, ".stet", "receipts", readdirSync(join(tmp, ".stet", "receipts")).find((x) => x.endsWith(".jsonl"))!);
  chmodSync(f, 0o444);
  await pay(g, "2");
  expect(await pay(g, "3")).toBe("done");
  chmodSync(f, 0o644);
  expect(lines.filter((l) => l.includes("could not write the receipt"))).toHaveLength(2);
});

const answer = async (g: G, n: number, wait = 60) =>
  text(await g.call(n, { name: "answer", arguments: { q: n } }, async () => {
    sent++;
    await Bun.sleep(wait);
    return { jsonrpc: "2.0", id: n, result: { content: [{ type: "text", text: "done" }] } };
  }));

test("G4-003: a log that cannot be written: no call goes out, also not many at once, not after a restart, not without an amount", async () => {
  const lines: string[] = [];
  const start = () => Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), log: (l) => lines.push(l) });
  const g = await start();
  expect(await answer(g, 1)).toBe("done");
  const rd = join(tmp, ".stet", "receipts");
  const log = join(rd, readdirSync(rd).find((x) => x.endsWith(".jsonl"))!);
  const text0 = readFileSync(log, "utf8");
  // A folder in the place of the log file: holds for every user, also for root (where 0444 is no hindrance).
  const breaks: [string, () => void, () => void][] = [
    ["not a file", () => (rmSync(log), mkdirSync(log)), () => (rmSync(log, { recursive: true }), writeFileSync(log, text0))],
    ...(process.getuid?.() === 0 ? [] : ([["read-only file", () => chmodSync(log, 0o444), () => chmodSync(log, 0o644)], ["read-only folder", () => chmodSync(rd, 0o555), () => chmodSync(rd, 0o755)]] as [string, () => void, () => void][])),
  ];
  for (const [name, damage, repair] of breaks) {
    sent = 0;
    damage();
    const all = await Promise.all([1, 2, 3, 4, 5, 6].map((n) => answer(g, n)));
    expect([name, sent, all.every((t) => t.includes("no call runs until one can be written again"))]).toEqual([name, 0, true]);
    lines.length = 0;
    expect(await answer(await start(), 9)).toContain("receipt");
    expect([name, sent, lines.some((l) => l.includes("warning: every call will be denied") && l.includes("receipt"))]).toEqual([name, 0, true]);
    repair();
    await answer(g, 10); // after a lost receipt the first call only tries the log
    expect([name, await answer(g, 11)]).toEqual([name, "done"]);
    writeFileSync(log, text0);
    rmSync(join(stateDir(), "heads"), { recursive: true, force: true });
  }
});

test("G4-003: the kept head cannot be written: no call goes out", async () => {
  if (process.getuid?.() === 0) return;
  const g = await open();
  expect(await answer(g, 1)).toBe("done");
  const heads = join(stateDir(), "heads");
  chmodSync(heads, 0o555);
  try {
    sent = 0;
    await Promise.all([1, 2, 3].map((n) => answer(g, n)));
    expect(sent).toBe(0);
  } finally {
    chmodSync(heads, 0o755);
  }
});

test("G4-007: a client's 1 MB name does not come back in the answer or the log", async () => {
  const lines: string[] = [];
  const g = await Gateway.open({ root: tmp, status: { allowSelfDeclared: true }, mandateFile: join(tmp, "m.json"), cert: join(tmp, "cert.json"), log: (l) => lines.push(l) });
  const big = "x".repeat(1_000_000);
  for (const [name, args] of [[big, {}], ["answer", { [`price_${big}`]: 1 }]] as const) {
    lines.length = 0;
    const r = await g.call(1, { name, arguments: args }, async () => ({ jsonrpc: "2.0", id: 1, result: {} }));
    expect(text(r)).toContain("Blocked by stet gateway");
    expect(JSON.stringify(r).length).toBeLessThan(10_000);
    expect(lines.join("\n").length).toBeLessThan(6000);
  }
});

test("G4-010: the clock is changed during a call: the receipt is written, without a start time that cannot be right", async () => {
  const now = Date.now;
  for (const [shift, start] of [[-120_000, false], [-30_000, true], [25 * 3600_000, false]] as const) {
    const g = await open();
    let go!: () => void;
    const p = pay(g, "1", new Promise<void>((r) => (go = r)));
    await Bun.sleep(50);
    try {
      Date.now = () => now() + shift;
      go();
      expect(await p).toBe("done");
    } finally {
      Date.now = now;
    }
    const r = readReceipts(tmp).at(-1)!.receipt;
    expect([shift, r.outcome, r.amount, r.started_at !== undefined]).toEqual([shift, "ok", "1", start]);
    if (start) expect(Date.parse(r.started_at!)).toBeLessThanOrEqual(now() + shift);
    expect(files()).toEqual([]);
  }
});

test("G4-011: a kill between the receipt and the removal of its file: the denial says that the amount may be in the sum twice", async () => {
  const g = await open();
  const at = new Date().toISOString();
  recordAction(tmp, { agent: AGENT, action: "refund", amount: "100", currency: "USD", outcome: "ok", decision: "allow", startedAt: at });
  plant(today(), reservation({ amount: "100", started_at: at }));
  const no = await pay(g, "50");
  expect(no).toContain("in the sum twice");
  expect(no).toContain("the same started_at");
});
