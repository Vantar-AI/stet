// Drives the running agent, all flows at once. e2e.sh compares the receipts with the expected ones.
import { existsSync, readFileSync } from "node:fs";
import pg from "pg";
import * as d from "./drive.mjs";

const n = Date.now();
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const args = (c, amount) => ({ amount, charge: `${c}${n}`, currency: "USD" });
const call = (tool, input) => `${tool} ${JSON.stringify(input)}`;
const inCode = (js) => call("prog", { js });
const signIn = async (u) => { const f = `${process.env.BANK}.cb.${u}`; for (let i = 0; i < 40 && !existsSync(f); i++) await wait(250); const url = readFileSync(f, "utf8"); await fetch(`${url}${url.includes("?") ? "&" : "?"}code=1`); };
const flow = (u, message, ms = 4000) => d.start(message, u, ms);
const yes = (a, u, ms = 4000) => d.approve(a.id, d.ask(a.ev)[0], u, "approve", ms);

/** The state of the open sign-in call as it would be after 25 hours. */
async function age(u) {
  const c = new pg.Client({ connectionString: process.env.STET_DATABASE_URL });
  await c.connect();
  const { rows } = await c.query("select agent, path, content from stet_eve_files where path like '.stet/eve/open/%' and content like $1", [`%person:${u}%`]);
  if (rows.length !== 1) throw new Error(`expected 1 open call of ${u}, found ${rows.length}`);
  const s = JSON.parse(rows[0].content);
  if (!s.waits) throw new Error("the call does not wait for the sign-in");
  s.started_at = new Date(Date.now() - 25 * 3600_000).toISOString();
  await c.query("begin");
  const { rows: v } = await c.query("update stet_eve_agents set ver = ver + 1 where agent = $1 returning ver", [rows[0].agent]);
  await c.query("update stet_eve_files set content = $3, ver = $4 where agent = $1 and path = $2", [rows[0].agent, rows[0].path, `${JSON.stringify(s)}\n`, v[0].ver]);
  await c.query("commit");
  await c.end();
}

await Promise.all([
  // a sign-in, without and with an approval before it
  (async () => { const u = `u1${n}`, a = await flow(u, call("refund_auth", args("a", "20.01"))); await signIn(u); await d.stream(a.id, 3000, u); })(),
  (async () => { const u = `u2${n}`, a = await flow(u, call("refund_auth", args("b", "40.02"))); await yes(a, u); await signIn(u); await d.stream(a.id, 3000, u); })(),
  // the sign-in comes after a day, other calls run in between, and then the bank does not answer
  (async () => { const u = `u3${n}`, a = await flow(u, call("refund_auth", args("fail", "40.03"))); await yes(a, u); await age(u); await flow(u.replace("u3", "u4"), call("refund_charge", args("c", "1.04")), 2500); await signIn(u); await d.stream(a.id, 3000, u); })(),
  // an approval, and the approval of the tool itself
  (async () => { const u = `u5${n}`, a = await flow(u, call("refund_charge", args("d", "41.05"))); await yes(a, u); })(),
  (async () => { const u = `u6${n}`, a = await flow(u, call("read_order", { id: `${n}` })); await yes(a, u); })(),
  // code mode: eve checks the program twice before it starts
  (async () => { const u = `u7${n}`; await flow(u, inCode(`return await tools.refund_charge(${JSON.stringify(args("e", "11.07"))})`), 5000); })(),
  (async () => { const u = `u8${n}`, a = await flow(u, inCode(`return await tools.refund_charge(${JSON.stringify(args("f", "42.08"))})`), 5000); await yes(a, u, 5000); })(),
  // an approved call that needs a sign-in, next to an approved program: eve sends no turn.paused for this sign-in
  (async () => { const u = `w2${n}`, a = await flow(u, `multi ${JSON.stringify([["refund_auth", args("m", "40.13")], ["prog", { js: `/*${"x".repeat(600)}*/ return 1` }]])}`); for (const i of d.ask(a.ev)) await d.approve(a.id, i, u, "approve", 1500); await signIn(u); await d.stream(a.id, 4000, u); })(),
  // a program that the mandate sends to a person
  (async () => { const u = `w1${n}`, a = await flow(u, inCode(`/*${"x".repeat(600)}*/ return await tools.refund_charge(${JSON.stringify(args("l", "5.12"))})`), 5000); await yes(a, u, 5000); })(),
  (async () => { const u = `u9${n}`; await flow(u, call("payer", { message: call("refund_charge", args("g", "12.09")) }), 6000); })(),
  // a workflow tool that eve holds back until the sign-in of its neighbour, for longer than the note of a process lives
  (async () => { const u = `v1${n}`, a = await flow(u, `multi ${JSON.stringify([["refund_auth", args("h", "20.10")], ["slow", args("i", "21.10")]])}`, 7000); await signIn(u); await d.stream(a.id, 7000, u); })(),
  (async () => { const u = `v2${n}`, a = await flow(u, inCode(`return await Promise.all([tools.refund_auth(${JSON.stringify(args("j", "7.11"))}), tools.slow(${JSON.stringify(args("k", "9.11"))})])`), 7000); await signIn(u); await d.stream(a.id, 7000, u); })(),
]);
