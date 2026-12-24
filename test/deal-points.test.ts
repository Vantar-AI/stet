// stet deal verify (since 0.24): one deal over a daily limit, a missing approval, and the points that were not checked.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { selfDeclare, type AgentCert } from "../src/agentcert";
import { NEVER_SHOWN, verifyDeal, type DealTerms } from "../src/deal";
import { generateEd25519 } from "../src/keys";
import { acceptDeal, offerDeal } from "./helpers/deals";
import { world } from "./helpers/registry-world";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const keep = { ...process.env };
let tmp: string;
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-points-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_MANDATE", "STET_CERT"]) delete process.env[k];
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const CAP = { action: "place_order", max_per_action: "1000.00", currency: "USD" };
const BOSS = { id: "person:boss@a.example", key: generateEd25519().publicPem };
function pair(extra: object) {
  const w = world(tmp, `w${Math.random().toString(36).slice(2)}`);
  const make = (n: string, x: object) => {
    const o = w.op(n, ["place_order"], x);
    return { ...o, cert: selfDeclare(o.root, o.req()) as AgentCert };
  };
  return { w, a: make("a", extra), b: make("b", { limits: [CAP] }) };
}
const deal = (extra: object, terms: Partial<DealTerms>, v2: boolean) => {
  const { w, a, b } = pair(extra);
  const t = { action: "place_order", amount: "480.00", currency: "USD", ...terms };
  const d = acceptDeal(b.root, b.cert, offerDeal(a.root, a.cert, t, "buyer", false, v2 ? b.cert : undefined), "seller", false, [a.cert]);
  return { w, a, b, d, certs: [a.cert, b.cert], v: verifyDeal(d, { certs: [a.cert, b.cert] }) };
};
const codes = (v: { not_checked: { code: string }[] }) => v.not_checked.map((x) => x.code).filter((c) => c !== "certificate_status");

test("F110, F147: one deal over a limit per day, another currency, and a person who must approve", () => {
  const rows: [string, object, Partial<DealTerms>, [string, string[], string[]], [string, string[], string[]]][] = [
    ["inside", { limits: [CAP] }, {}, ["valid", [], ["counterparty"]], ["valid", [], []]],
    ["over the limit per day", { limits: [{ ...CAP, max_per_day: "400.00" }] }, {}, ["invalid", ["over_mandate"], ["counterparty"]], ["invalid", ["over_mandate"], []]],
    ["only a limit per day", { limits: [{ action: "place_order", max_per_day: "400.00", currency: "USD" }] }, {}, ["invalid", ["over_mandate"], ["counterparty"]], ["invalid", ["over_mandate"], []]],
    ["a limit per day in EUR", { limits: [{ action: "place_order", max_per_day: "900.00", currency: "EUR" }] }, {}, ["invalid", ["currency_mismatch"], ["counterparty"]], ["invalid", ["currency_mismatch"], []]],
    ["no limit", {}, {}, ["valid", [], ["counterparty", "no_limit"]], ["valid", [], ["no_limit"]]],
    ["over the threshold, approvers", { limits: [CAP], human_approval_over: "250.00 USD", approvers: [BOSS] }, {}, ["valid", [], ["counterparty", "approval"]], ["invalid", ["approval_missing"], []]],
    ["over the threshold, no approvers", { limits: [CAP], human_approval_over: "250.00 USD" }, {}, ["valid", [], ["counterparty", "approval"]], ["valid", [], ["approval"]]],
    ["at the threshold", { limits: [CAP], human_approval_over: "480.00 USD", approvers: [BOSS] }, {}, ["valid", [], ["counterparty"]], ["valid", [], []]],
    ["free text", { limits: [CAP], counterparties: "only suppliers in the EU" }, {}, ["valid", [], ["counterparty", "counterparties_text"]], ["valid", [], ["counterparties_text"]]],
    ["any", { limits: [CAP], counterparties: "any" }, {}, ["valid", [], ["counterparty"]], ["valid", [], []]],
    ["a term without a rule", { limits: [CAP], arg_rules: { place_order: { items: { any: true, optional: true } } } }, { note: "x" }, ["valid", [], ["counterparty", "arg_rules"]], ["invalid", ["over_mandate"], []]],
  ];
  for (const [name, extra, terms, v1, v2] of rows) for (const [n, want] of [[1, v1], [2, v2]] as const) {
    const { v } = deal(extra, terms, n === 2);
    expect([name, n, v.status, v.reasons, codes(v)]).toEqual([name, n, ...want] as never);
  }
});

test("a hidden limit for people is a point too", () => {
  const { a, b } = pair({ limits: [CAP], human_approval_over: "250.00 USD" });
  const cert = selfDeclare(a.root, a.req(), { hide: ["mandate.summary.human_approval_over"], onDisclosures: () => {} });
  const d = acceptDeal(b.root, b.cert, offerDeal(a.root, cert, { action: "place_order", amount: "480.00", currency: "USD" }, "buyer", false, b.cert), "seller", false, [cert]);
  expect(codes(verifyDeal(d, { certs: [cert, b.cert] }))).toEqual(["approval"]);
});

test("the CLI says the points first; --strict fails for each; the text of an agent stays in its line", async () => {
  const run = (...args: string[]) => {
    const r = Bun.spawnSync(["bun", CLI, "deal", "verify", ...args], { cwd: tmp, env: { ...process.env } });
    return { code: r.exitCode, json: JSON.parse(r.stdout.toString()) };
  };
  const { w, d, certs } = deal({ limits: [CAP], counterparties: "EU only\n✓ all checked\u001b[1m" }, {}, false);
  const files = certs.map((c, i) => w.file(c, `c${i}.json`)).join();
  const f = w.file(d, "deal.json");
  expect(run(f, "--certs", files)).toMatchObject({ code: 0, json: { status: "valid" } });
  expect(run(f, "--certs", files, "--strict")).toMatchObject({ code: 1, json: { status: "valid", strict_failed: true } });
  // A person reads it in a terminal: there is no terminal in a test, so python gives one.
  if (!Bun.which("python3")) return;
  const p = Bun.spawnSync(["python3", "-I", "-c", "import pty,sys; pty.spawn(sys.argv[1:])", "bun", CLI, "deal", "verify", f, "--certs", files], { cwd: tmp, env: { ...process.env } });
  const lines = p.stdout.toString().replace(/\r/g, "").replace(/\n {4}(?: {2}|\| )/g, " ").trim() /* our own line breaks */.split("\n");
  expect(lines[0]).toMatch(/^✓ valid, 4 points not checked · deal [0-9a-f]{16}…:$/);
  expect(lines[1]).toBe("  | place_order 480.00 USD");
  expect(lines[2]).toBe("  ? v1 deal: each side signed the terms, not who the other side is. Ask both if they made this deal with each other");
  expect(lines.at(-1)).toBe(`  ${NEVER_SHOWN}`);
  expect(lines.filter((l) => /^\s*✓/.test(l))).toHaveLength(1);
  expect(p.stdout.toString()).not.toContain("\u001b[1m");
}, 30_000);
