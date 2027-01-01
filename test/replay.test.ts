// stet act replay (0.32): a new mandate against the calls of a log. It must agree with the live check, and say so when it cannot know.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, setSystemTime, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAction, loadMandateBytes, recordAction } from "../src/act";
import { argsHash } from "../src/gateway";
import { generateEd25519, privateKeyFromPem, sha } from "../src/keys";
import { payeesFor, planPayeeList, signPayeeList } from "../src/payeelist";
import { writePin } from "../src/anchor";
import { addPerson } from "../src/people";
import { readArgsDir, replay } from "../src/replay";
import { ensureKeys, readReceipts } from "../src/receipts";

const BOT = "agent:acme.example/bot";
const ANNA = "person:anna@example.com";
const A = "DE89370400440532013000";
const B = "GB82WEST12345698765432";
let root: string;
let saved: string;
beforeEach(() => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-replay-test-")));
  process.env.STET_STATE_DIR = join(tmp, "state");
  root = join(tmp, "f");
  saved = join(tmp, "args");
  for (const d of [join(root, ".stet"), saved]) mkdirSync(d, { recursive: true });
  ensureKeys(root);
});
afterEach(() => {
  setSystemTime();
  rmSync(join(root, ".."), { recursive: true, force: true });
});

const mandate = (o: object = {}, name = "m.json") => {
  const f = join(root, "..", name);
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: BOT, actions: ["pay", "search"], limits: [{ action: "pay", currency: "EUR", max_per_action: "1000.00" }], signed_by: "person:cfo@acme.example", ...o }));
  return f;
};
let n = 0;
/** One live call: check, run, record, and keep its arguments as a file. */
function live(f: string, action: string, amount?: string, args: Record<string, unknown> = {}, o: { outcome?: "ok" | "error" | "unknown"; approve?: boolean; tool?: string } = {}) {
  const money = amount === undefined ? {} : { amount, currency: "EUR" };
  const d = checkAction(root, { action, ...money, args, args_sha256: argsHash(args) }, f);
  const ran = d.decision === "allow" || (d.decision === "ask" && o.approve !== false);
  recordAction(root, { agent: BOT, action, ...money, args: JSON.stringify(args), argsSha256: argsHash(args), mandateFile: f, decision: d.decision, outcome: ran ? (o.outcome ?? "ok") : "blocked", ...(ran && d.decision === "ask" ? { approvedBy: ANNA } : {}), startedAt: new Date().toISOString() });
  writeFileSync(join(saved, `${n++}.json`), JSON.stringify(args));
  return d.decision;
}
const again = (f: string, withArgs = true, o: object = {}) => {
  const m = loadMandateBytes(f);
  return replay(root, readReceipts(root).map((x) => x.receipt), m.doc, { toolMap: m.toolMap, ...(withArgs ? { args: readArgsDir(saved).byHash } : {}), ...o });
};
const short = (r: ReturnType<typeof replay>) => ({ calls: r.calls, same: r.same, looser: r.looser.map((x) => `${x.line} ${x.was}>${x.now} ${x.rule ?? ""}`.trim()), stricter: r.stricter.map((x) => `${x.line} ${x.was}>${x.now} ${x.rule}`), cannot: r.cannot_tell.map((x) => `${x.line} ${x.rule}`) });

test("the same mandate gives the same answer to each call that it checked live", () => {
  const f = mandate({
    limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "900.00", approval_over: "300.00", approval_sum_by: ["iban"], once_by: ["iban", "ref"] }],
    history: [{ action: "pay", first_time_by: ["iban"] }, { action: "search", max_calls: 3, per_minutes: 60 }],
    arg_rules: { pay: { iban: { max_length: 34 }, ref: { max_length: 5, on_fail: "ask" } } },
  });
  const was: string[] = [];
  const pay = (iban: string, ref: string, amount = "100.00", o = {}) => was.push(live(f, "pay", amount, { iban, ref }, o));
  pay(A, "1", "100.00", { approve: false });
  pay(A, "1");
  pay(A, "2");
  pay(A, "2"); // paid before
  pay(B, "3", "50.00", { outcome: "error" });
  pay(B, "3", "50.00");
  pay(A, "4", "250.00"); // over the sum for one account
  pay(A, "5", "501.00"); // over the limit
  pay(A, "6", "400.00", { outcome: "unknown" }); // over the day
  pay(A, "too long", "10.00");
  pay("x".repeat(40), "7", "10.00");
  for (let i = 0; i < 5; i++) was.push(live(f, "search", undefined, { q: i }));
  expect(new Set(was)).toEqual(new Set(["allow", "ask", "deny"]));
  expect(short(again(f))).toEqual({ calls: 16, same: 16, looser: [], stricter: [], cannot: [] });
  // Without the arguments: the receipts of the same rules say enough.
  expect(short(again(f, false))).toEqual({ calls: 16, same: 16, looser: [], stricter: [], cannot: [] });
});

test("300 calls of 12 days with every rule: the replay says what the live check said", () => {
  const f = mandate({
    limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "1500.00", approval_over: "300.00", approval_sum_by: ["iban"], once_by: ["iban", "ref"] }],
    history: [{ action: "pay", first_time_by: ["iban"] }, { action: "pay", max_calls: 6, per_minutes: 120, on_over: "ask" }, { action: "search", max_calls: 3, per_minutes: 90 }, { action: "search", max_calls: 10, per_minutes: 1440 }],
  });
  let seed = 7;
  const rnd = (to: number) => (seed = (seed * 48271) % 2147483647) % to;
  let t = Date.parse("2026-12-01T00:00:00Z");
  const seen = new Map<string, number>();
  for (let i = 0; i < 300; i++) {
    setSystemTime((t += rnd(115) * 60_000 + 1000));
    const outcome = (["ok", "ok", "ok", "error", "unknown"] as const)[rnd(5)];
    const o = { outcome, approve: rnd(4) > 0 };
    const d = rnd(3) ? live(f, "pay", `${rnd(520) + 1}.00`, rnd(20) ? { iban: `DE0000${rnd(8)}`, ref: `R${rnd(60)}` } : { iban: "DE00001" }, o) : live(f, "search", undefined, { q: rnd(5) }, o);
    seen.set(d, (seen.get(d) ?? 0) + 1);
  }
  expect(Math.min(...["allow", "ask", "deny"].map((d) => seen.get(d) ?? 0))).toBeGreaterThan(20);
  expect(short(again(f))).toEqual({ calls: 300, same: 300, looser: [], stricter: [], cannot: [] });
});

test("with only a part of the arguments no answer is wrong", () => {
  const old = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "1500.00" }] });
  let seed = 11;
  const rnd = (to: number) => (seed = (seed * 48271) % 2147483647) % to;
  let t = Date.parse("2026-12-01T00:00:00Z");
  for (let i = 0; i < 160; i++) {
    setSystemTime((t += rnd(70) * 60_000 + 1000));
    live(old, "pay", `${rnd(520) + 1}.00`, { iban: `X${rnd(6)}`, ref: `R${rnd(40)}`, i }, { outcome: (["ok", "ok", "ok", "error", "unknown"] as const)[rnd(5)] });
  }
  const limit = { action: "pay", currency: "EUR", max_per_action: "400.00", max_per_day: "1200.00" };
  const next = [
    mandate({ limits: [limit], history: [{ action: "pay", first_time_by: ["iban"] }, { action: "pay", max_calls: 2, per_minutes: 90, on_over: "ask" }] }, "1.json"),
    mandate({ limits: [{ ...limit, approval_over: "250.00", approval_sum_by: ["iban"], once_by: ["iban", "ref"] }] }, "2.json"),
    mandate({ limits: [limit], arg_rules: { pay: { iban: { one_of: ["X1", "X2", "X3"], on_fail: "ask" }, ref: { any: true }, i: { any: true } } } }, "3.json"),
  ];
  const all = [...readArgsDir(saved).byHash];
  const by = (r: ReturnType<typeof replay>) => new Map([...r.looser, ...r.stricter, ...r.cannot_tell].map((x) => [x.line, x.now ?? "?"]));
  for (const f of next) {
    const full = by(again(f));
    expect([...full.values()]).not.toContain("?");
    let told = 0;
    for (const keep of [2, 3, 10]) {
      const part = by(again(f, true, { args: new Map(all.filter(() => rnd(10) < keep - 1)) }));
      for (let line = 1; line <= 160; line++) {
        const x = part.get(line);
        if (x === "?") continue;
        told++;
        expect([f, keep, line, x]).toEqual([f, keep, line, full.get(line)]);
      }
    }
    expect(told).toBeGreaterThan(100);
  }
});

test("an answer that depends on a call that nobody can judge is no answer", () => {
  const limits = [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "500.00" }];
  const old = mandate({ limits });
  live(old, "pay", "400.00", { iban: A });
  live(old, "pay", "200.00", { iban: B }); // over the day
  const next = mandate({ limits, arg_rules: { pay: { iban: { one_of: [B] } } } }, "n.json");
  const second = new Map([[argsHash({ iban: B }), { iban: B }]]);
  expect(short(again(next))).toMatchObject({ looser: ["2 deny>allow"], stricter: ["1 allow>deny argument_rule"] });
  expect(short(again(next, true, { args: second }))).toMatchObject({ same: 0, cannot: ["1 argument_rule", "2 earlier_call"] });
});

test("the live check under the new mandate says the same, also for a call without a payee, and never another thing with a part of the arguments", () => {
  const limit = { action: "pay", currency: "EUR", max_per_action: "400.00", max_per_day: "1200.00" };
  const next = [
    { limits: [{ ...limit, approval_over: "250.00", approval_sum_by: ["iban"], once_by: ["iban", "ref"] }] },
    { limits: [limit], history: [{ action: "pay", first_time_by: ["iban", "ref"] }, { action: "pay", max_calls: 2, per_minutes: 90, on_over: "ask" }] },
    { limits: [limit], human_approval_over: "200.00 EUR", history: [{ action: "pay", first_time_by: ["iban"] }], arg_rules: { pay: { iban: { one_of: ["X1", "X2", "X3"], on_fail: "ask" }, ref: { any: true }, i: { any: true } } } },
  ];
  let seed = 5;
  const rnd = (to: number) => (seed = (seed * 48271) % 2147483647) % to;
  let t = Date.parse("2026-12-01T00:00:00Z");
  const old = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "1500.00" }] });
  const calls = Array.from({ length: 90 }, (_, i) => {
    setSystemTime((t += rnd(70) * 60_000 + 1000));
    const args = { ...(rnd(6) ? { iban: `X${rnd(6)}` } : {}), ...(rnd(9) ? { ref: `R${rnd(20)}` } : {}), ...(rnd(4) ? { i } : {}) };
    const c = { at: t, amount: rnd(8) ? `${rnd(520) + 1}.00` : "0.00", args, outcome: (["ok", "ok", "ok", "error", "unknown"] as const)[rnd(5)]! };
    return { ...c, ran: live(old, "pay", c.amount, args, { outcome: c.outcome }) !== "deny" };
  });
  const receipts = readReceipts(root).map((x) => x.receipt);
  const all = [...readArgsDir(saved).byHash];
  for (const [q, o] of next.entries()) {
    const f = mandate(o, `n${q}.json`);
    const m = loadMandateBytes(f);
    root = join(root, "..", `live${q}`); // the same calls again, now under the new mandate
    mkdirSync(join(root, ".stet"), { recursive: true });
    ensureKeys(root);
    const said = calls.map((c) => {
      setSystemTime(c.at);
      const money = { amount: c.amount, currency: "EUR" };
      const d = checkAction(root, { action: "pay", ...money, args: c.args, args_sha256: argsHash(c.args) }, f).decision;
      if (c.ran && d !== "deny") recordAction(root, { agent: BOT, action: "pay", ...money, args: JSON.stringify(c.args), argsSha256: argsHash(c.args), mandateFile: f, decision: d, outcome: c.outcome, ...(d === "ask" ? { approvedBy: ANNA } : {}), startedAt: new Date().toISOString() });
      return d;
    });
    for (const keep of [10, 8, 5, 0]) {
      const r = replay(root, receipts, m.doc, { args: new Map(all.filter(() => rnd(10) < keep)) });
      const open = new Map([...r.looser, ...r.stricter, ...r.cannot_tell].map((x) => [x.line, x.now]));
      const now = receipts.map((x, i) => (open.has(i + 1) ? open.get(i + 1) : x.decision));
      expect([q, keep, now.map((x, i) => x ?? said[i])]).toEqual([q, keep, said]);
      if (keep === 10) expect(r.cannot_tell).toEqual([]);
    }
  }
});

test("what stet act check does not read, and what it cannot see, the replay does not use", () => {
  const map = { tool_map: { send_mail: { action: "mail", arg_names: { to: "recipient" } }, send: { action: "pay", amount_arg: "amount", currency_arg: "currency" } } };
  const f = mandate({ ...map, actions: ["mail", "pay"], arg_rules: { mail: { to: { email_domain: ["acme.com"] } }, pay: { iban: { max_length: 34 } } } });
  const rec = (action: string, tool: string, args: object, money = {}) => {
    const d = checkAction(root, { action, ...money, args: args as Record<string, unknown>, args_sha256: argsHash(args as never) }, f).decision;
    recordAction(root, { agent: BOT, action, tool, ...money, args: JSON.stringify(args), argsSha256: argsHash(args as never), mandateFile: f, decision: d, outcome: d === "deny" ? "blocked" : "ok" });
    writeFileSync(join(saved, `${tool}.json`), JSON.stringify(args));
    return d;
  };
  expect([rec("mail", "send_mail", { to: "x@acme.com" }), rec("pay", "send", { iban: A, amount: "1.00", currency: "EUR" }, { amount: "1.00", currency: "EUR" })]).toEqual(["allow", "deny"]);
  expect(short(again(f))).toMatchObject({ calls: 2, same: 2 });
});

test("two payments at the same time: the second one sees the first one only when it was reserved", () => {
  const t = (s: number) => new Date(Date.parse("2026-12-01T10:00:00Z") + s * 1000);
  const old = mandate();
  for (const [from, to] of [[0, 50], [10, 60]] as const) {
    setSystemTime(t(to));
    recordAction(root, { agent: BOT, action: "pay", amount: "50.00", currency: "EUR", args: "{}", argsSha256: argsHash({}), mandateFile: old, decision: "allow", outcome: "ok", startedAt: t(from).toISOString() });
  }
  const limit = { action: "pay", currency: "EUR", max_per_action: "400.00" };
  expect(short(again(mandate({ limits: [limit] }, "a.json")))).toMatchObject({ same: 2 });
  expect(short(again(mandate({ limits: [{ ...limit, max_per_day: "900.00" }] }, "b.json"))).stricter).toEqual(["2 allow>ask last_result_unknown"]);
});

test("an ok call that nobody can judge does not close an open one", () => {
  const old = mandate({ limits: undefined });
  const at = (s: string) => setSystemTime(Date.parse(`2026-12-0${s}:00Z`));
  const pay = (when: string, amount: string, iban: string, outcome: "ok" | "unknown" = "ok") => {
    at(when);
    recordAction(root, { agent: BOT, action: "pay", amount, currency: "EUR", args: JSON.stringify({ iban }), argsSha256: argsHash({ iban }), mandateFile: old, decision: "allow", outcome, startedAt: new Date().toISOString() });
  };
  pay("1T20:00", "400.00", "BAD");
  pay("1T21:00", "110.00", "u", "unknown");
  pay("1T21:30", "300.00", "w");
  pay("1T22:00", "110.00", "u");
  pay("2T03:00", "110.00", "u");
  const next = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "500.00" }], arg_rules: { pay: { iban: { one_of: ["u", "w"] } } } }, "n.json");
  const args = (...ids: string[]) => new Map(ids.map((iban) => [argsHash({ iban }), { iban }]));
  expect(short(again(next, true, { args: args("BAD", "u", "w") })).stricter).toEqual(["1 allow>deny argument_rule", "4 allow>deny over_daily_limit", "5 allow>ask last_result_unknown"]);
  expect(short(again(next, true, { args: args("u", "w") })).cannot).toEqual(["1 argument_rule", "2 earlier_call", "3 earlier_call", "4 earlier_call", "5 earlier_call"]);
});

test("a rule for another currency makes no call unsure", () => {
  const old = mandate();
  for (const iban of [A, B]) live(old, "pay", "20.00", { iban });
  live(old, "pay", "20.00", { iban: A, n: 1 });
  const next = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "1000.00" }, { action: "pay", currency: "USD", max_per_action: "10.00", once_by: ["iban"] }], history: [{ action: "pay", max_calls: 9, per_minutes: 60 }] }, "n.json");
  expect(short(again(next))).toMatchObject({ calls: 3, same: 3 });
  expect(short(again(next, false))).toMatchObject({ calls: 3, same: 3 });
});

test("calls that ran at the same time count as they did live", () => {
  const t = (s: number) => new Date(Date.parse("2026-12-01T10:00:00Z") + s * 1000);
  const f = mandate({ limits: undefined, history: [{ action: "search", max_calls: 1, per_minutes: 60, on_over: "ask" }, { action: "pay", first_time_by: ["iban"] }], amount_actions: undefined });
  const rec = (action: string, from: number, to: number, decision: "allow" | "ask") => {
    setSystemTime(t(to));
    recordAction(root, { agent: BOT, action, ...(action === "pay" ? { amount: "1.00", currency: "EUR" } : {}), args: JSON.stringify({ iban: A }), argsSha256: argsHash({ iban: A }), mandateFile: f, decision, outcome: "ok", ...(decision === "ask" ? { approvedBy: ANNA } : {}), startedAt: t(from).toISOString() });
  };
  rec("search", 10, 20, "ask"); // began second, ended first
  rec("search", 0, 30, "allow");
  rec("pay", 40, 50, "ask"); // both first payments were approved before one of them had ended
  rec("pay", 41, 51, "ask");
  writeFileSync(join(saved, "a.json"), JSON.stringify({ iban: A }));
  expect(short(again(f))).toMatchObject({ calls: 4, same: 4 });
});

test("a payee list of today: without the arguments nobody can say if the payee is on it", () => {
  const pair = generateEd25519();
  const key = privateKeyFromPem(pair.privatePem);
  addPerson(root, ANNA, pair.publicPem);
  writePin(root);
  const sign = (o: { add?: string[]; remove?: string[] }) => signPayeeList(root, planPayeeList(root, "suppliers", { add: (o.add ?? []).map((value) => ({ value, state: "allow" })), remove: o.remove, expires: "2099-12-31" }), ANNA, key);
  const f = mandate({ arg_rules: { pay: { iban: { payee_list: "suppliers" } } } });
  sign({ add: [A, B] });
  for (const iban of [A, B]) expect(live(f, "pay", "20.00", { iban })).toBe("allow");
  live(f, "pay", "2000.00", { iban: A }); // over the limit, whoever the payee is
  const now = (withArgs: boolean) => short(again(f, withArgs, { payees: (action: string) => payeesFor(root, loadMandateBytes(f).doc.arg_rules?.get(action)) }));
  expect([now(true), now(false)]).toEqual([{ calls: 3, same: 3, looser: [], stricter: [], cannot: [] }, { calls: 3, same: 1, looser: [], stricter: [], cannot: ["1 payee_list", "2 payee_list"] }]);
  sign({ remove: [A] });
  expect(now(true)).toMatchObject({ same: 2, stricter: ["1 allow>deny payee_not_listed"] });
  expect(now(false)).toMatchObject({ same: 1, cannot: ["1 payee_list", "2 payee_list"] });
});

test("the first payment to each account would ask once, and the calls over the number would stop", () => {
  const old = mandate();
  for (const iban of [A, A, B, A]) live(old, "pay", "20.00", { iban });
  for (let i = 0; i < 4; i++) live(old, "search", undefined, { q: i });
  const next = mandate({ history: [{ action: "pay", first_time_by: ["iban"] }, { action: "search", max_calls: 2, per_minutes: 60 }] }, "n.json");
  expect(short(again(next))).toEqual({ calls: 8, same: 4, looser: [], stricter: ["1 allow>ask first_payment", "3 allow>ask first_payment", "7 allow>deny too_many_calls", "8 allow>deny too_many_calls"], cannot: [] });
  // No arguments: nobody can say which account it was. That is no answer, and never a guess.
  expect(short(again(next, false)).cannot).toEqual(["1 no_arguments", "2 no_arguments", "3 no_arguments", "4 no_arguments"]);
});

test("a call that the new mandate stops is not in the sum of the next ones; what it lets through comes first", () => {
  const old = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "500.00", max_per_day: "900.00" }] });
  for (const a of ["400.00", "90.00", "400.00", "600.00", "10.00"]) live(old, "pay", a, {});
  const next = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "700.00", max_per_day: "500.00" }] }, "n.json");
  expect(short(again(next))).toMatchObject({ looser: [], stricter: ["3 allow>deny over_daily_limit"], same: 4 }); // 400 + 90 + 10
  const wide = mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "700.00" }] }, "w.json");
  expect(short(again(wide))).toMatchObject({ looser: ["4 deny>allow"], stricter: [] });
  // The same payment again is asked live as long as its result is not known.
  live(wide, "pay", "5.00", { x: 1 }, { outcome: "unknown" });
  expect(live(wide, "pay", "5.00", { x: 1 })).toBe("ask");
  expect(short(again(wide)).looser).toEqual(["4 deny>allow"]);
});

test("what the log does not show: new argument rules, an amount, another agent's mandate; what the mandate did not decide is not counted", () => {
  const old = mandate({ limits: undefined, on_behalf: "own_mandate" });
  live(old, "search", undefined, { to: "x@example.com" });
  live(old, "pay", undefined, {});
  recordAction(root, { agent: BOT, action: "search", mandateFile: old, decision: "allow", outcome: "ok", onBehalfOf: "agent:peer.example/x" });
  recordAction(root, { agent: BOT, action: "search", decision: "deny", outcome: "blocked", why: { reason_code: "cert_invalid" } });
  const rules = { arg_rules: { search: { to: { email_domain: ["other.example"] } } }, on_behalf: "both" };
  expect(short(again(mandate(rules, "n.json"), false))).toMatchObject({ calls: 3, cannot: ["1 argument_rule", "2 no_amount", "3 argument_rule"] });
  expect(short(again(mandate(rules, "n.json")))).toMatchObject({ stricter: ["1 allow>deny argument_rule"] });
  expect(short(again(mandate({ on_behalf: "both" }, "b.json"))).cannot).toContain("3 on_behalf");
  expect(short(again(mandate({}, "c.json"))).stricter).toContain("3 allow>deny on_behalf_denied");
  expect(again(old, true, { from: "2099-01-01" }).calls).toBe(0);
});

test("on the command line: exit codes, a broken log, and nothing in the folder changes", () => {
  const old = mandate();
  for (const iban of [A, B]) live(old, "pay", "20.00", { iban });
  const next = mandate({ history: [{ action: "pay", first_time_by: ["iban"] }] }, "n.json");
  const run = (...a: string[]) => {
    const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "main.ts"), "act", "replay", ...a, ...(a.includes("--root") ? [] : ["--root", root]), "--json"], { cwd: saved, env: { ...process.env } });
    return { code: p.exitCode, ...(JSON.parse(p.stdout.toString()) as { error?: { code: string }; stricter?: unknown[]; warnings?: string[] }) };
  };
  const state = (dir = join(root, ".stet")): string[] => readdirSync(dir, { recursive: true }).map(String).sort().map((f) => `${f} ${statSync(join(dir, f)).mtimeMs}`);
  const before = state();
  expect(run("--mandate", old)).toMatchObject({ code: 0, same: 2 });
  writeFileSync(join(saved, "bad.json"), "{");
  const r = run("--mandate", next, "--args-dir", saved);
  expect([r.code, r.stricter?.length, r.warnings?.length]).toEqual([1, 2, 1]);
  expect(state()).toEqual(before);
  expect(existsSync(join(root, ".stet", "keys", "sum.key"))).toBe(false);
  for (const bad of [["--mandate", join(saved, "none.json")], ["--mandate", old, "--from", "2026-02-31"], ["--mandate", old, "--amount", "3"], ["--mandate", old, "--args-dir", join(saved, "none")]]) expect([bad, run(...bad).code]).toEqual([bad, 2]);
  // Nothing to compare is no good news: a wrong folder, or a day without calls.
  expect(run("--mandate", old, "--from", "2099-01-01")).toMatchObject({ code: 1, calls: 0, warnings: [expect.stringContaining("no call was compared")] });
  const other = mkdtempSync(join(root, "..", "empty-"));
  expect(run("--mandate", old, "--root", other)).toMatchObject({ code: 1, calls: 0 });
  const day = join(root, ".stet", "receipts", readdirSync(join(root, ".stet", "receipts"))[0]!);
  // A line that somebody added with the right chain and no signature of this folder: it could make a payee known.
  const good = readFileSync(day, "utf8");
  const last = readReceipts(root).at(-1)!;
  writeFileSync(day, `${good}${JSON.stringify({ ...last.receipt, id: "x1", decision: "ask", approved_by: ANNA, prev: sha(last.line), sig: "forged" })}\n`);
  const forged = run("--mandate", next, "--args-dir", saved);
  expect([forged.code, forged.error]).toEqual([2, expect.objectContaining({ code: "LOG_BROKEN", message: expect.stringContaining("bad_signature") })]);
  writeFileSync(day, good);
  writeFileSync(day, readFileSync(day, "utf8").split("\n").slice(1).join("\n"));
  expect(run("--mandate", old)).toMatchObject({ code: 2, error: { code: "LOG_BROKEN" } });
});

test("earlier calls that nobody can judge and that still ran: open in the worst case only, and never left out of a sum (review K)", () => {
  const at = (hm: string) => `2026-12-01T${hm}:00.000Z`;
  const r = (id: number, from: string, to: string, amount: string, args: object, more: object = {}) => ({ v: 1, id: `r${id}`, ts: at(to), started_at: at(from), kind: "act", agent: BOT, action: "pay", amount, currency: "EUR", decision: "allow", outcome: "ok", args_sha256: argsHash(args as never), prev: null, sig: "", ...more });
  const [x1, x2, x3] = [{ iban: "X1", ref: "R1" }, { iban: "X2", ref: "R2" }, { iban: "X1", ref: "R3" }];
  // Call 2 has no known result, and call 4 is the same and still runs. The new mandate stops both, so call 5 is free.
  const log = [r(1, "10:00", "10:01", "50.00", x1), r(2, "10:30", "10:31", "110.00", x2, { outcome: "unknown" }), r(3, "11:40", "11:41", "50.00", x3), r(5, "13:20", "13:21", "110.00", x2, { decision: "ask", approved_by: ANNA }), r(4, "12:10", "13:40", "110.00", x2, { decision: "ask", approved_by: ANNA })];
  const m = loadMandateBytes(mandate({ history: [{ action: "pay", max_calls: 1, per_minutes: 60 }], arg_rules: { pay: { iban: { one_of: ["X1", "X2"] }, ref: { any: true } } } }));
  const said = (args: object[]) => short(replay(root, log as never, m.doc, { args: new Map(args.map((a) => [argsHash(a as never), a])) as never }));
  expect(said([x1, x2, x3])).toMatchObject({ looser: ["4 ask>allow"], stricter: ["2 allow>deny too_many_calls", "5 ask>deny too_many_calls"], cannot: [] });
  expect(said([x2]).cannot).toContain("4 earlier_call");
  // Two gateways on one folder. The amount of the first call is not known, and it still runs: no sum can be made.
  const tool = { tool: "send", checked_by: "gateway" };
  const two = [r(2, "10:30", "10:31", "300.00", x2, tool), r(1, "10:00", "11:00", "300.00", x1, tool)];
  const day = loadMandateBytes(mandate({ limits: [{ action: "pay", currency: "EUR", max_per_action: "400.00", max_per_day: "500.00" }], tool_map: { send: { action: "pay", amount_arg: "amount", currency_arg: "currency" } } }, "d.json"));
  const full = { ...x2, amount: "300.00", currency: "EUR" };
  const second = { ...two[0]!, args_sha256: argsHash(full as never) };
  expect(short(replay(root, [second, two[1]] as never, day.doc, { toolMap: day.toolMap, args: new Map([[second.args_sha256, full]]) as never })).cannot).toEqual(["1 earlier_call", "2 tool_map"]);
});
