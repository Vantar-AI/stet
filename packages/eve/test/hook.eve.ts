// The hook with the real policy, on a local folder: what eve sends, in the order in which eve 1.28 sends it.
import { expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { emptySessionView, foldEvents } from "eve/events";

const run = existsSync(join(import.meta.dir, "../vendor/engine.mjs")) ? test : test.skip; // bun run build:engine
process.env.EVE_DEV = "1";
process.env.STET_KEY ??= Buffer.from(generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" })).toString("base64");
process.env.STET_DIR ??= mkdtempSync(join(tmpdir(), "stet-hook-"));
const anna = { attributes: {}, authenticator: "slack", principalId: "anna", principalType: "user" };
let n = 0;

async function setup() {
  const policy = await import("../extension/lib/policy.ts");
  const events = ((await import("../extension/hooks/receipts.ts")).default as never as { events: Record<string, (e: unknown, c: unknown) => unknown> }).events;
  const agent = `agent:example.com/hook${n++}`;
  const a = policy.stetApproval({ approvers: "requester", mandate: {
    v: 1, type: "stet-mandate", agent, signed_by: "person:o@example.com", actions: ["refund", "prog", "read_order"],
    limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "100.00", currency: "USD" }],
    tool_map: { refund_charge: { action: "refund", amount_arg: "amount", currency_arg: "currency" } }, human_approval_over: "30.00 USD", expires: "2099-12-31",
  } });
  const session = { id: `hook${n}` };
  const root = () => join(process.env.STET_DIR!, readdirSync(process.env.STET_DIR!).find((d) => existsSync(join(process.env.STET_DIR!, d, "agent.txt")) && readFileSync(join(process.env.STET_DIR!, d, "agent.txt"), "utf8") === agent)!);
  return {
    ask: (callId: string, amount: string) => a.request({ callId, session, toolInput: { amount, currency: "USD" }, toolName: "refund_charge" } as never),
    prog: (callId: string) => a.request({ callId, session, toolInput: { js: "1" }, toolName: "prog" } as never),
    raw: (req: object) => a.request({ session, ...req } as never),
    yes: (callId: string) => a.response!({ request: { callId, principal: anna, toolName: "refund_charge" }, response: { decision: "approve", principal: anna }, session } as never),
    send: (type: string, data: object, view: unknown = emptySessionView()) => events[type]!({ data, type }, { now: new Date(), session, view }),
    receipts: () => { const d = join(root(), ".stet/receipts"); return readdirSync(d).filter((f) => f.endsWith(".jsonl")).flatMap((f) => readFileSync(join(d, f), "utf8").trim().split("\n").map((l) => JSON.parse(l) as { outcome: string; amount: string })).map((x) => `${x.outcome} ${x.amount}`); },
    state: (callId: string) => { const d = join(root(), ".stet/eve/open"); return readdirSync(d).map((f) => JSON.parse(readFileSync(join(d, f), "utf8"))).find((s) => s && callId) as Record<string, unknown>; },
  };
}
// The view as eve builds it, from the facts of its stream.
const viewOf = (facts: [string, object][]) => foldEvents(emptySessionView(), facts.map(([type, data], line) => ({ data, meta: { at: new Date(0).toISOString(), last: true, position: { index: 0, line } }, type })) as never);
const signIn = (callId: string, origin?: object, kind = "sign-in") => viewOf([
  ["turn.started", { turnId: "turn_0" }],
  ...["done", callId].flatMap((c): [string, object][] => [["call.requested", { callId: c, capability: { kind: "tool", name: "refund_charge" }, owner: { turnId: "turn_0" } }], ["call.started", { callId: c }]]),
  ["call.settled", { callId: "done", outcome: "completed" }],
  ["interaction.opened", { interactionId: "i1", ...(origin ? { origin } : {}), request: { kind, prompt: "?" }, subject: origin ? { callId } : { turnId: "turn_0" } }],
]);
const paused = { awaiting: [{ interactionId: "i1" }], turnId: "turn_0" };

run("a call that ends has a receipt with its outcome", async () => {
  const t = await setup();
  for (const [id, outcome, amount] of [["a", "completed", "10.00"], ["b", "failed", "11.00"], ["c", "interrupted", "12.00"], ["d", "rejected", "13.00"]] as const) {
    await t.ask(id, amount); if (outcome !== "rejected") await t.send("call.started", { callId: id });
    await t.send("call.settled", { callId: id, outcome, output: {} });
  }
  expect(t.receipts()).toEqual(["ok 10.00", "unknown 11.00", "unknown 12.00", "blocked 13.00"]);
});

run("N1: approve, sign in, run: one receipt", async () => {
  const t = await setup();
  expect(await t.ask("a", "40.00")).toBe("user-approval");
  expect(await t.yes("a")).toMatchObject({ status: "allowed" });
  expect(await t.ask("a", "40.00")).toBe("user-approval");
  await t.send("call.started", { callId: "a" });
  await t.send("turn.paused", paused, signIn("a"));
  expect(await t.ask("a", "40.00")).toBe("user-approval"); // eve knows the approval
  await t.send("call.started", { callId: "a" });
  await t.send("call.settled", { callId: "a", outcome: "completed", output: {} });
  expect(t.receipts()).toEqual(["ok 40.00"]);
});

run("a pause that is no sign-in of this session does not excuse a second run", async () => {
  for (const view of [signIn("a", { interactionId: "x", sessionId: "child" }), signIn("a", undefined, "approval")]) {
    const t = await setup();
    await t.ask("a", "20.00"); await t.send("call.started", { callId: "a" });
    await t.send("turn.paused", paused, view);
    expect(await t.ask("a", "20.00")).toBe("user-approval");
    expect(t.receipts()).toEqual(["unknown 20.00"]);
  }
});

// One turn: "a" with the given state, next to a call that waits for something.
const other = (state: "requested" | "approval" | "running", kind: string, more: [string, object][] = [], child = false) => viewOf([
  ["turn.started", { turnId: "turn_0" }],
  ...["a", "b"].map((c): [string, object] => ["call.requested", { callId: c, capability: { kind: "tool", name: "refund_charge" }, owner: { turnId: "turn_0" } }]),
  ["call.started", { callId: "b" }],
  ...(state === "running" ? [["call.started", { callId: "a" }] as [string, object]] : []),
  ...(state === "approval" ? [["interaction.opened", { interactionId: "i0", request: { kind: "approval", prompt: "?" }, subject: { callId: "a" } }] as [string, object]] : []),
  ["interaction.opened", { interactionId: "i1", request: { kind, prompt: "?" }, subject: kind === "sign-in" && !child ? { turnId: "turn_0" } : { callId: "b" }, ...(child ? { origin: { interactionId: "x", sessionId: "child" } } : {}) }],
  ...more,
]);

run("N2, R2: a call that did not start before the pause is not free, one that runs stays free", async () => {
  for (const [state, cleared] of [["requested", undefined], ["approval", undefined], ["running", true]] as const) {
    const t = await setup();
    await t.ask("a", "20.00");
    await t.send("turn.paused", paused, other(state, "question"));
    expect([state, t.state("a").cleared]).toEqual([state, cleared]);
    expect(t.state("a").waits).toBeUndefined();
  }
});

run("R2: a call that eve holds back until the sign-in of another call: no receipt of a first run", async () => {
  const t = await setup();
  await t.ask("a", "21.00");
  await t.send("turn.paused", paused, other("requested", "sign-in"));
  expect(await t.ask("a", "21.00")).toBeUndefined();
  await t.send("call.started", { callId: "a" });
  await t.send("call.settled", { callId: "a", outcome: "completed", output: {} });
  expect(t.receipts()).toEqual(["ok 21.00"]);
});

run("a sign-in of a subagent does not excuse the call that runs next to it", async () => {
  const t = await setup();
  await t.ask("a", "20.00"); await t.send("call.started", { callId: "a" });
  await t.send("turn.paused", paused, other("running", "sign-in", [], true));
  expect(t.state("a").waits).toBeUndefined();
  await t.send("turn.paused", paused, other("running", "sign-in"));
  expect(t.state("a").waits).toBe(true);
});

run("T1: a sign-in that comes without a pause: the call goes on, a question of a tool changes nothing", async () => {
  const t = await setup();
  await t.ask("a", "20.00"); await t.send("call.started", { callId: "a" });
  await t.send("interaction.opened", { request: { kind: "question" }, subject: { turnId: "turn_0" } }, other("running", "sign-in"));
  await t.send("interaction.opened", { request: { kind: "sign-in" }, subject: { callId: "b" } }, other("running", "sign-in"));
  expect(t.state("a").waits).toBeUndefined();
  await t.send("interaction.opened", { request: { kind: "sign-in" }, subject: { turnId: "turn_0" } }, other("running", "sign-in"));
  expect(t.state("a").waits).toBe(true);
});

run("T2: an approved call that is not a program does not run twice, also when two checks come before the start", async () => {
  const t = await setup();
  const del = () => t.raw({ callId: "d", toolInput: { id: "7" }, toolName: "read_order" });
  expect(await del()).toBeUndefined();
  await t.yes("d");
  await del();
  expect(await del()).toMatchObject({ type: "denied" });
});

run("R6: the program around the call that signs in gets no excuse", async () => {
  const t = await setup();
  await t.ask("b", "20.00"); await t.send("call.started", { callId: "b" });
  await t.send("turn.paused", paused, other("requested", "sign-in", [["call.requested", { callId: "b/1", capability: { kind: "tool", name: "refund_charge" }, owner: { callId: "b" } }], ["call.started", { callId: "b/1" }]]));
  expect(t.state("b").waits).toBeUndefined();
});

run("S4: free, held back in a pause, then started with no new check: its failed end counts", async () => {
  const t = await setup();
  await t.ask("a", "20.00");
  await t.send("turn.paused", paused, other("requested", "question"));
  await t.send("call.started", { callId: "a" });
  await t.send("call.settled", { callId: "a", outcome: "failed" });
  expect(t.receipts()).toEqual(["unknown 20.00"]);
});

run("R1: eve starts a call that still waits: its failed end counts", async () => {
  const t = await setup();
  expect(await t.ask("a", "40.00")).toBe("user-approval");
  await t.send("call.started", { callId: "a" });
  await t.send("call.settled", { callId: "a", outcome: "failed" });
  expect(t.receipts()).toEqual(["unknown 40.00"]);
});

run("N4: two checks before the start are one call. After the start a check is a second run", async () => {
  const t = await setup();
  expect(await t.prog("p")).toBeUndefined();
  expect(await t.prog("p")).toBeUndefined();
  await t.send("call.started", { callId: "p" });
  await t.prog("p");
  expect(t.receipts()).toEqual(["unknown undefined"]);
});

run("a receipt that cannot be written stops the turn, but not for a call that did not run", async () => {
  const t = await setup();
  await t.ask("a", "20.00"); await t.ask("b", "10.00");
  const dir = join(process.env.STET_DIR!, readdirSync(process.env.STET_DIR!).find((d) => existsSync(join(process.env.STET_DIR!, d, "agent.txt")) && readFileSync(join(process.env.STET_DIR!, d, "agent.txt"), "utf8").endsWith(`hook${n - 1}`))!);
  writeFileSync(join(dir, ".stet/keys/public.pem"), "broken");
  const [ran, not] = await Promise.allSettled([t.send("call.settled", { callId: "a", outcome: "completed" }), t.send("call.settled", { callId: "b", outcome: "rejected" })].map((x) => Promise.resolve(x)));
  expect(ran!.status).toBe("rejected");
  expect(not!.status).toBe("fulfilled");
}, 20_000);
