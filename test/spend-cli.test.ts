// Group 4, decision 1: stet act check --reserve and stet act record --reservation (opt-in, for hooks).
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readReceipts } from "../src/receipts";
import { today } from "../src/spec";

const AGENT = "agent:acme.com/bot";
const ID = "00000000-0000-4000-8000-000000000001";
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const mandate = (o: object = {}) => ({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["refund"], limits: [{ action: "refund", max_per_day: "200", currency: "USD" }], signed_by: "person:jane@acme.com", ...o });
let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-spend-"));
  writeFileSync(join(tmp, "m.json"), JSON.stringify(mandate()));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));
const dir = () => join(tmp, ".stet", "spend");
const files = () => (existsSync(dir()) ? readdirSync(dir()).filter((f) => f.endsWith(".json")) : []);

const cli = async (...a: string[]) => {
  const p = Bun.spawn(["bun", CLI, "act", ...a, "--root", tmp, "--json"], { stdout: "pipe", stderr: "pipe" });
  const [out, err] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
  return { code: await p.exited, err, out: JSON.parse(out) as Record<string, unknown> & { why?: string; reservation?: string } };
};
const check = (amount: string, ...more: string[]) => cli("check", "--action=refund", `--amount=${amount}`, "--currency=USD", `--mandate=${join(tmp, "m.json")}`, `--agent=${AGENT}`, ...more);

test("five stet act check --reserve at the same moment: only as many as the daily limit has room for", async () => {
  const all = await Promise.all([1, 2, 3, 4, 5].map(() => check("100", "--reserve")));
  expect(all.map((r) => r.code).sort()).toEqual([0, 0, 3, 3, 3]);
  const ids = all.flatMap((r) => (r.code === 0 ? [r.out.reservation!] : []));
  expect(files().sort()).toEqual(ids.map((i) => `${i}.json`).sort());
  expect(all.find((r) => r.code === 3)!.out.why).toContain("not for an agent");
  // The receipt of the call settles it: counted once. A blocked call gives its amount back.
  const rec = (id: string, outcome: string) => cli("record", "--action=refund", "--amount=100", "--currency=USD", `--agent=${AGENT}`, "--decision=allow", `--outcome=${outcome}`, `--reservation=${id}`);
  expect((await rec(ids[0]!, "ok")).code).toBe(0);
  expect((await rec(ids[1]!, "blocked")).code).toBe(0);
  expect(files()).toEqual([]);
  expect((await check("100")).code).toBe(0);
  expect((await check("101")).code).toBe(3);
}, 60_000);

test("act check --reserve: nothing without the flag, in observe mode, for a deny or an ask nobody answered", async () => {
  expect((await check("1")).code).toBe(0);
  expect((await check("1", "--reserve", "--observe")).code).toBe(0);
  expect((await check("201", "--reserve")).code).toBe(3);
  writeFileSync(join(tmp, "m.json"), JSON.stringify(mandate({ human_approval_over: "50 USD" })));
  const ask = await check("100", "--reserve");
  expect([ask.code, ask.out.reservation]).toEqual([4, undefined]);
  expect(files()).toEqual([]);
  // A person said yes, by name: the exit code stays 4 (not a signed approval), the amount is reserved.
  const named = await check("100", "--reserve", "--approved-by=person:jane@acme.com");
  expect(named.code).toBe(4);
  expect(files()).toEqual([`${named.out.reservation}.json`]);
  expect((await check("150", "--reserve", "--approved-by=person:jane@acme.com")).code).toBe(3);
}, 60_000);

test("act check --reserve: a folder that cannot be written is never an allow; --reserve takes no value", async () => {
  mkdirSync(join(tmp, ".stet"), { recursive: true });
  writeFileSync(dir(), "x");
  const r = await check("1", "--reserve");
  expect(r.code).not.toBe(0);
  expect(r.code).not.toBe(4);
  rmSync(dir());
  expect((await check("1", "--reserve=yes")).code).toBe(2);
  expect((await cli("check", "--action=refund", "--amount=1", "--currency=USD", `--mandate=${join(tmp, "m.json")}`, "--reserve")).code).toBe(2); // whose call?
}, 30_000);

test("act record with an unknown or malformed --reservation still writes the receipt", async () => {
  for (const [id, code] of [[`${today()}.${ID}`, 0], ["../../m", 1]] as const) {
    const r = await cli("record", "--action=refund", "--amount=1", "--currency=USD", `--agent=${AGENT}`, "--decision=allow", `--reservation=${id}`);
    expect(r.code).toBe(code);
    if (code) expect(r.out).toMatchObject({ written: true, ignored: [expect.stringContaining("--reservation")] }); // G4-013
    else expect(r.err).toContain("warning"); // G4-004
  }
  expect(readReceipts(tmp)).toHaveLength(2);
  expect(existsSync(join(tmp, "m.json"))).toBe(true);
}, 30_000);

test("G4-004: act record settles only the reservation of the same call; another one stays, exit 1, and the receipt is written", async () => {
  const id = (await check("200", "--reserve")).out.reservation!;
  const rec = (...a: string[]) => cli("record", "--decision=allow", `--reservation=${id}`, ...a);
  const same = ["--action=refund", "--amount=200", "--currency=USD", `--agent=${AGENT}`];
  const other = (i: number, v: string) => same.map((x, n) => (n === i ? v : x));
  const wrong = [["--action=answer", `--agent=${AGENT}`], other(1, "--amount=1"), other(2, "--currency=EUR"), other(3, "--agent=agent:other.com/x"), [...same, "--for=agent:peer.com/a"]];
  for (const a of wrong) {
    const r = await rec(...a);
    expect([a, r.code, r.out.written]).toEqual([a, 1, true]);
    expect(JSON.stringify(r.out)).toContain("is for another call");
    expect(files()).toEqual([`${id}.json`]);
  }
  expect(readReceipts(tmp)).toHaveLength(wrong.length);
  expect((await rec(...other(1, "--amount=200.00"))).code).toBe(0); // the same number
  expect(files()).toEqual([]);
}, 60_000);
