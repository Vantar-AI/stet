import { expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const built = existsSync(join(import.meta.dir, "../vendor/engine.mjs")); // bun run build:engine
const run = built ? test : test.skip;
const load = async () => (await import("../extension/lib/policy.ts")).stetApproval;
process.env.EVE_DEV = "1";
process.env.STET_KEY = Buffer.from(generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" })).toString("base64");
for (const n of ["STET_DATABASE_URL", "DATABASE_URL", "POSTGRES_URL", "VERCEL"]) delete process.env[n];
const mandate = {
  v: 1, type: "stet-mandate", agent: "agent:example.com/policy", signed_by: "person:o@example.com", actions: ["refund"],
  limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "5000.00", currency: "USD" }],
  tool_map: { refund_charge: { action: "refund", amount_arg: "amount", currency_arg: "currency" } }, human_approval_over: "30.00 USD", expires: "2099-12-31",
};
const user = (principalId: string, over: object = {}) => ({ attributes: {}, authenticator: "slack", principalId, principalType: "user", ...over });
const input = (amount: string) => ({ amount, currency: "USD" });
let n = 0;
const req = (toolName: string, toolInput: unknown, session = `s${n++}`, callId = "call_0") => ({ callId, toolName, toolInput, session: { id: session } }) as never;
const res = (session: string, toolName: string, requester: unknown, person: unknown, decision = "approve") =>
  ({ session: { id: session }, request: { callId: "call_0", toolName, principal: requester }, response: { decision, principal: person } }) as never;

run("F9: no database and no folder: the call does not run", async () => {
  delete process.env.STET_DIR;
  const a = (await load())({ mandate, approvers: "requester" });
  expect(await a.request(req("refund_charge", input("1.00")))).toMatchObject({ type: "denied" });
  process.env.STET_DIR = mkdtempSync(join(tmpdir(), "stet-policy-"));
  expect(await a.request(req("refund_charge", input("1.00")))).toBeUndefined();
});

run("F5: requester: only the same signed-in person", async () => {
  const a = (await load())({ mandate, approvers: "requester" });
  expect(await a.request(req("refund_charge", input("40.00"), "x1"))).toBe("user-approval");
  const nobody = user("anonymous", { principalType: "anonymous", authenticator: "none" });
  const status = async (who: unknown, person: unknown) => (await a.response!(res("x1", "refund_charge", who, person))).status;
  expect(await status(null, user("eve"))).toBe("rejected");
  expect(await status(null, nobody)).toBe("rejected");
  expect(await status(nobody, nobody)).toBe("rejected");
  expect(await status(user("anna"), user("bob"))).toBe("rejected");
  expect(await status(user("anna"), user("anna", { authenticator: "web" }))).toBe("rejected");
  expect(await status(user("anna"), user("anna"))).toBe("allowed");
});

run("F19: a list of approvers: with the channel, and never a service", async () => {
  const a = (await load())({ mandate, approvers: { "slack/U1": "anna@example.com", U2: "bob@example.com" } });
  await a.request(req("refund_charge", input("40.00"), "x2"));
  const status = async (p: unknown) => (await a.response!(res("x2", "refund_charge", null, p))).status;
  expect(await status(user("U1", { authenticator: "web" }))).toBe("rejected");
  expect(await status(user("U2", { principalType: "service" }))).toBe("rejected");
  expect(await status(user("constructor"))).toBe("rejected");
  expect(await status(user("U1"))).toBe("allowed");
});

run("F10, F18: a tool that Stet does not look at", async () => {
  const a = (await load())({ mandate, approvers: { U1: "anna@example.com" }, unlisted: "ignore" });
  expect(await a.request(req("get_weather", {}))).toBeUndefined();
  expect((await a.response!(res("x3", "get_weather", user("bob"), user("bob")))).status).toBe("allowed");
  expect((await a.response!(res("x3", "get_weather", user("bob"), user("U1")))).status).toBe("rejected");
  for (const t of ["crm__refund_charge", "Refund_Charge"]) expect(await a.request(req(t, input("9999.00")))).toMatchObject({ type: "denied" });
});

run("F11: the prompt has the reason of its own call, and no markup from the arguments", async () => {
  const a = (await load())({ mandate, approvers: "requester" });
  await a.request(req("refund_charge", input("49.00"), "y1"));
  await a.request(req("refund_charge", input("31.00"), "y2"));
  expect(a.prompt!({ callId: "call_0", input: input("49.00"), toolName: "refund_charge" } as never)).toContain("49.00");
  const m = { ...mandate, actions: ["mail"], tool_map: {}, limits: undefined, human_approval_over: undefined, arg_rules: { mail: { to: { email_domain: ["example.com"], on_fail: "ask" } } } };
  const b = (await load())({ mandate: m, approvers: "requester" });
  const bad = { to: "\u202Ex <https://evil.example|click> *yes*" };
  expect(await b.request(req("mail", bad, "y3"))).toBe("user-approval");
  expect(b.prompt!({ callId: "call_0", input: bad, toolName: "mail" } as never)).not.toMatch(/[\u202E<>*|]|:\/\//);
});

run("a mandate with a rule that asks needs approvers", async () => {
  const { human_approval_over: _, ...rest } = mandate;
  const make = await load();
  expect(() => make({ mandate: { ...rest, arg_rules: { refund: { note: { max_length: 5, on_fail: "ask" } } } } })).toThrow("Say who may approve");
  expect(() => make({ mandate: rest })).not.toThrow();
});

run("N5: the folder is for development only", async () => {
  const { stdout } = Bun.spawnSync(["bun", "-e", `const { getStore } = await import(${JSON.stringify(join(import.meta.dir, "../extension/lib/runtime.ts"))}); console.log(await getStore().then(() => "open", (e) => e.message))`], { env: { ...process.env, EVE_DEV: "", STET_DIR: tmpdir() } });
  expect(stdout.toString()).toContain("no database");
});

run("N8: an id that looks like the name of another channel", async () => {
  const a = (await load())({ mandate, approvers: { "slack/U1": "anna@example.com" } });
  await a.request(req("refund_charge", input("40.00"), "n8"));
  expect((await a.response!(res("n8", "refund_charge", null, user("slack/U1", { authenticator: "web" })))).status).toBe("rejected");
});

run("N9: the person sees the value that the call has", async () => {
  const a = (await load())({ mandate: { ...mandate, arg_rules: undefined, actions: ["refund"] }, approvers: "requester" });
  const i = { amount: "40.00", currency: "USD" };
  await a.request(req("refund_charge", i, "n9"));
  const { plain } = await import("../extension/lib/policy.ts");
  expect(plain("to john_smith@evil.example")).toBe("to john_smith@evil.example");
  expect(plain("a*b <u> https://x.y")).toBe("a\\x2ab \\x3cu\\x3e https:\\x2f/x.y");
});

run("the database pool gives up on a silent network", async () => {
  const { poolOptions } = await import("../extension/lib/runtime.ts");
  const o = poolOptions("postgres://x");
  expect(o.query_timeout).toBe(20_000);
  expect(o.connectionTimeoutMillis).toBe(10_000);
});
