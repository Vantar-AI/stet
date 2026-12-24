// stet-deal v2 (DEALS.md): the offer names the other side, and deal_sha256 covers the offer with both certificates.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { certSha, selfDeclare, type AgentCert } from "../src/agentcert";
import { acceptCancel, cancelDeal, dealSha, signedBody, verifyDeal, type Deal, type DealCancel, type DealTerms } from "../src/deal";
import { canonical, sealWith, sha, signWith } from "../src/keys";
import { folderPrivateKey, readReceipts } from "../src/receipts";
import { world } from "./helpers/registry-world";
import { acceptDeal, offerDeal } from "./helpers/deals";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const TERMS: DealTerms = { action: "place_order", amount: "480.00", currency: "USD" };
let tmp: string;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-d2-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});

const lim = { limits: [{ action: "place_order", max_per_action: "1000.00", currency: "USD" }] };
function agents(...names: string[]) {
  const w = world(tmp);
  return names.map((n) => {
    const o = w.op(n, ["place_order"], lim);
    return { ...o, cert: selfDeclare(o.root, o.req()) };
  });
}
type Agent = ReturnType<typeof agents>[number];
const offer = (from: Agent, to: Agent, terms = TERMS, role = "buyer") => offerDeal(from.root, from.cert, terms, role, true, to.cert);
const accept = (by: Agent, o: Deal, from: Agent, role = "seller") => acceptDeal(by.root, by.cert, o, role, true, [from.cert]);
/** `deal` with party `i` changed and signed again with the key of `by`. */
const resign = (deal: Deal, i: number, by: Agent, x: object): Deal => {
  const parties = deal.parties.map((p, k) => (k === i ? { ...p, ...x } : p));
  const d = { ...deal, parties };
  parties[i] = { ...parties[i]!, sig: signWith(folderPrivateKey(by.root), signedBody(d, i)) };
  return d;
};

test("round trip: the offer names the other side, the hash is the one of the first signature, and the deal is valid", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const o = offer(a, b);
  expect(Object.keys(o)).toEqual(["v", "type", "id", "terms", "to", "parties"]);
  expect([o.v, o.to]).toEqual([2, { agent: b.id, cert_sha256: certSha(b.cert) }]);
  const { sig: _s, ...first } = o.parties[0]!;
  expect(dealSha(o)).toBe(sha(canonical({ v: 2, type: "stet-deal", id: o.id, terms: o.terms, to: o.to, party: first })));
  const deal = accept(b, o, a);
  expect(dealSha(deal)).toBe(dealSha(o));
  expect(verifyDeal(deal, { certs: [a.cert, b.cert] })).toMatchObject({ status: "valid", reasons: [], deal_sha256: dealSha(o) });
  for (const x of [a, b]) expect(readReceipts(x.root).at(-1)!.receipt.deal_sha256).toBe(dealSha(o));
  // The same terms offered again are another deal.
  expect(dealSha(offer(a, b))).not.toBe(dealSha(o));
});

test("a third agent cannot take the place of either side", () => {
  const [a, b, c] = agents("a", "b", "c") as [Agent, Agent, Agent];
  const o = offer(a, b);
  const certs = [a.cert, b.cert, c.cert];
  expect(() => accept(c, o, a)).toThrow(/this offer is for agent:b\.example\/bot/);
  const deal = accept(b, o, a);
  // C signs as the second party all the same.
  const second = resign(deal, 1, c, { agent: c.id, cert: c.cert.serial, cert_sha256: certSha(c.cert), mandate_sha256: c.cert.mandate.sha256 });
  expect(verifyDeal(second, { certs }).reasons).toEqual(["wrong_party"]);
  // C puts its own offer of the same terms in front of B's signature.
  const first = resign(deal, 0, c, { agent: c.id, cert: c.cert.serial, cert_sha256: certSha(c.cert), mandate_sha256: c.cert.mandate.sha256 });
  expect(verifyDeal(first, { certs }).reasons).toEqual(["bad_sig"]);
  // The same agent name on another self-declared certificate is another party.
  const { sig: _s, ...body } = { ...c.cert, agent: { ...c.cert.agent, id: b.id }, operator: { ...c.cert.operator, domain: b.domain } };
  const twin = sealWith(folderPrivateKey(c.root), body) as unknown as AgentCert;
  expect(() => acceptDeal(c.root, twin, o, "seller", true, [a.cert])).toThrow(/with another certificate/);
  const named = resign(deal, 1, c, { cert: twin.serial, cert_sha256: certSha(twin) });
  expect(verifyDeal(named, { certs: [a.cert, twin] }).reasons).toEqual(["wrong_party"]);
});

test("any changed field breaks a signature, and a field that nobody signed is refused", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const certs = [a.cert, b.cert];
  const deal = accept(b, offer(a, b), a);
  const p = deal.parties;
  const cases: [string, Deal, string][] = [
    ["terms", { ...deal, terms: { ...deal.terms, amount: "1.00" } }, "bad_sig"],
    ["id", { ...deal, id: "deal_20261201_a1b2c3d4e5f6" }, "bad_sig"],
    ["time of the offer", { ...deal, parties: [{ ...p[0]!, ts: "2026-12-01T00:00:00.000Z" }, p[1]!] }, "bad_sig"],
    ["time of the acceptance", { ...deal, parties: [p[0]!, { ...p[1]!, ts: "2026-12-01T00:00:00.000Z" }] }, "bad_sig"],
    ["roles", { ...deal, parties: [{ ...p[0]!, role: "seller" }, { ...p[1]!, role: "buyer" }] }, "bad_sig"],
    ["order", { ...deal, parties: [p[1]!, p[0]!] }, "wrong_party"],
    ["an extra field in the deal", { ...deal, discount: "50%" } as Deal, "bad_format"],
    ["an extra field in a party", { ...deal, parties: [{ ...p[0]!, note: "x" } as never, p[1]!] }, "bad_format"],
    ["an extra field in to", { ...deal, to: { ...deal.to!, name: "x" } as never }, "bad_format"],
    ["no to", { ...deal, to: undefined }, "bad_format"],
    ["to is no hash", { ...deal, to: { ...deal.to!, cert_sha256: "x" } }, "bad_format"],
    ["v 3", { ...deal, v: 3 } as never, "bad_format"],
    ["one party", { ...deal, parties: [p[0]!] }, "missing_party"],
    ["no party", { ...deal, parties: [] }, "missing_party"],
    ["a party is null", { ...deal, parties: [null, p[1]!] } as never, "bad_format"],
    ["an array of signatures", { ...deal, parties: [{ ...p[0]!, sig: [p[0]!.sig] } as never, p[1]!] }, "bad_format"],
  ];
  for (const [what, d, reason] of cases) expect([what, verifyDeal(d, { certs }).reasons.join()]).toEqual([what, expect.stringContaining(reason)]);
});

test("a signature of a v1 deal does not hold in a v2 deal, nor the reverse", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const certs = [a.cert, b.cert];
  const v1 = acceptDeal(b.root, b.cert, offerDeal(a.root, a.cert, TERMS));
  const v2 = accept(b, offer(a, b), a);
  expect(verifyDeal(v1, { certs }).status).toBe("valid");
  expect(verifyDeal({ ...v1, v: 2, to: v2.to }, { certs }).reasons).toEqual(["bad_sig"]);
  const { to: _t, ...rest } = v2;
  expect(verifyDeal({ ...rest, v: 1 }, { certs }).reasons).toEqual(["bad_sig"]);
  // v1 with `to` beside the terms: nobody signed it, so it is not a way to read a v1 deal as one with a named party.
  expect(verifyDeal({ ...v1, to: v2.to } as Deal, { certs }).reasons).toEqual(["bad_format"]);
});

test("two sides with the same role, an offer to oneself, and an offer without a certificate to check are refused", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  expect(() => offer(a, a)).toThrow(/own certificate/);
  const o = offer(a, b);
  expect(() => accept(b, o, a, "buyer")).toThrow(/role buyer/);
  expect(() => acceptDeal(b.root, b.cert, o)).toThrow(/--certs/);
  const v1 = offerDeal(a.root, a.cert, TERMS);
  expect(() => acceptDeal(b.root, b.cert, v1, "buyer")).toThrow(/role buyer/);
  const both = resign(accept(b, o, a), 1, b, { role: "buyer" });
  expect(verifyDeal(both, { certs: [a.cert, b.cert] }).reasons).toEqual(["bad_format"]);
});

test("a cancel record holds for one offer: not for a new one with the same id and terms", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const deal = accept(b, offer(a, b), a);
  const cancel = cancelDeal(a.root, a.cert, deal, "x");
  expect(cancel.deal_sha256).toBe(dealSha(deal));
  const again = resign({ ...deal, parties: [deal.parties[0]!] }, 0, a, { ts: new Date(Date.now() + 5).toISOString() });
  const second = accept(b, again, a);
  expect(second.id).toBe(deal.id);
  expect(verifyDeal(second, { certs: [a.cert, b.cert], records: [cancel] }).reasons).toEqual(["bad_cancel"]);
});

/** A record signed again by `by` with other fields. */
const reseal = (by: Agent, r: DealCancel, x: object): DealCancel => {
  const { sig: _s, ...body } = { ...r, ...x };
  return sealWith(folderPrivateKey(by.root), body) as unknown as DealCancel;
};
const orders = <T>(x: T[]): T[][] => (x.length < 2 ? [x] : x.flatMap((v, i) => orders([...x.slice(0, i), ...x.slice(i + 1)]).map((r) => [v, ...r])));
const v1Deal = (a: Agent, b: Agent, terms = TERMS) => acceptDeal(b.root, b.cert, offerDeal(a.root, a.cert, terms));

test("cancel records: the status does not depend on their order, and one more cancel changes no accepted one", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  for (const deal of [v1Deal(a, b), accept(b, offer(a, b), a)]) {
    const check = (...records: DealCancel[]) => [...new Set(orders(records).map((r) => verifyDeal(deal, { certs: [a.cert, b.cert], records: r }).status))];
    const c = cancelDeal(a.root, a.cert, deal, "x");
    const yes = acceptCancel(b.root, b.cert, deal, c);
    const own = cancelDeal(b.root, b.cert, deal, "y");
    const early = reseal(a, c, { ts: new Date(Date.parse(c.ts) - 60_000).toISOString() });
    const old = reseal(a, c, { ts: "2026-01-01T00:00:00.000Z" });
    expect(check(c)).toEqual(["disputed"]);
    expect(check(c, yes)).toEqual(["cancelled"]);
    expect(check(c, own)).toEqual(["cancelled"]);
    expect(check(early, c, yes)).toEqual(["cancelled"]);
    expect(check(old, c, yes)).toEqual(["cancelled"]);
    expect(check(own, yes)).toEqual(["disputed"]); // both records are of B: A asked for nothing here
    // A consent without the cancel it answers: B agreed to something that this file does not show.
    expect(check(yes)).toEqual(["disputed"]);
    expect(verifyDeal(deal, { certs: [a.cert, b.cert], records: [yes] }).details.join()).toMatch(/agent:b\.example\/bot agreed to a cancel .* is not here/);
  }
});

test("a cancel that is dated before the deal does not cancel it", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const window: DealTerms = { ...TERMS, cancel: { mode: "window", hours: 24 } };
  const certs = [a.cert, b.cert];
  for (const deal of [v1Deal(a, b, window), accept(b, offer(a, b, window), a)]) {
    const c = cancelDeal(a.root, a.cert, deal, "x");
    const t = Date.parse(deal.parties[1]!.ts);
    const at = (ms: number) => reseal(a, c, { ts: new Date(t + ms).toISOString() });
    const received = (ms: number) => new Date(t + ms).toISOString();
    const status = (r: DealCancel, cancelReceived?: string) => verifyDeal(deal, { certs, records: [r], cancelReceived }).status;
    const H = 3_600_000;
    expect(status(at(-300 * 24 * H), received(H))).toBe("disputed");
    expect(status(at(-6 * 60_000), received(H))).toBe("disputed");
    expect(status(at(-4 * 60_000), received(H))).toBe("cancelled"); // the clocks of two machines
    expect([status(at(H), received(2 * H)), status(at(H), received(24 * H))]).toEqual(["cancelled", "cancelled"]);
    expect([status(at(H), received(25 * H)), status(at(25 * H), received(25 * H)), status(at(5 * H), received(H))]).toEqual(["disputed", "disputed", "disputed"]);
    // Without the time of the checker only the canceller's own clock says so.
    const v = verifyDeal(deal, { certs, records: [at(H)] });
    expect([deal.v, v.status, v.not_checked.map((x) => x.code).includes("cancel_time")]).toEqual(deal.v === 1 ? [1, "cancelled", true] : [2, "disputed", true]);
    expect([...v.details, ...v.warnings].join()).toMatch(/by the clock of agent:a\.example\/bot only.*--cancel-received/);
    // A time that is not ISO in UTC compares with nothing.
    for (const ts of ["Dec 1 2026", "2026-12-01", "2026-12-01T00:00:00+14:00"]) expect(verifyDeal(deal, { certs, records: [reseal(a, c, { ts })] }).reasons).toEqual(["bad_format"]);
  }
});

test("v1: records of an earlier deal with the same id and terms do not cancel a later one", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const deal = v1Deal(a, b);
  const c = cancelDeal(a.root, a.cert, deal, "x");
  const records = [c, acceptCancel(b.root, b.cert, deal, c)];
  const later = resign(resign(deal, 0, a, { ts: new Date(Date.now() + 3_600_000).toISOString() }), 1, b, { ts: new Date(Date.now() + 3_600_000).toISOString() });
  expect(verifyDeal(deal, { certs: [a.cert, b.cert], records }).status).toBe("cancelled");
  const v = verifyDeal(later, { certs: [a.cert, b.cert], records });
  expect([v.status, v.details.join()]).toEqual(["disputed", expect.stringMatching(/dated before the deal/)]);
});

test("CLI: --cancel-received takes one UTC time that is not in the future", () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const file = (n: string, v: unknown) => (writeFileSync(join(tmp, n), JSON.stringify(v)), join(tmp, n));
  const deal = accept(b, offer(a, b, { ...TERMS, cancel: { mode: "window", hours: 24 } }), a);
  const args = [file("deal.json", deal), file("cancel.json", cancelDeal(a.root, a.cert, deal, "x")), "--certs", `${file("a.json", a.cert)},${file("b.json", b.cert)}`];
  const run = (...more: string[]) => Bun.spawnSync(["bun", CLI, "deal", "verify", ...args, ...more], { cwd: tmp, env: { ...process.env, STET_REGISTRY: join(tmp, "none") } });
  expect(run().exitCode).toBe(1);
  expect(run("--cancel-received", new Date().toISOString()).exitCode).toBe(0);
  for (const bad of ["yesterday", "2099-01-01T00:00:00Z", "2026-12-01"]) expect(run("--cancel-received", bad).exitCode).toBe(2);
});

test("CLI and MCP: --to and to_cert write v2, without them v1 with a warning", async () => {
  const [a, b] = agents("a", "b") as [Agent, Agent];
  const file = (n: string, v: unknown) => (writeFileSync(join(tmp, n), JSON.stringify(v)), join(tmp, n));
  const [terms, ca, cb] = [file("terms.json", TERMS), file("a.json", a.cert), file("b.json", b.cert)];
  const env = { ...process.env, HOME: tmp, STET_REGISTRY: join(tmp, "none") } as Record<string, string>;
  const cli = (who: Agent, ...args: string[]) => {
    const r = Bun.spawnSync(["bun", CLI, "deal", ...args, "--root", who.root], { cwd: tmp, env });
    return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
  };
  const o1 = cli(a, "offer", "--terms", terms, "--to", cb, "--cert", ca);
  expect([o1.code, o1.err]).toEqual([0, ""]);
  const saved = JSON.parse(o1.out).file as string;
  expect(JSON.parse(readFileSync(saved, "utf8")).v).toBe(2);
  expect(cli(b, "accept", saved, "--cert", cb).out).toMatch(/--certs/);
  const done = cli(b, "accept", saved, "--cert", cb, "--certs", ca);
  expect(done.code).toBe(0);
  expect(cli(b, "verify", JSON.parse(done.out).file, "--certs", `${ca},${cb}`).code).toBe(0);
  const old = cli(a, "offer", "--terms", terms, "--cert", ca);
  expect(old.code).toBe(0);
  expect(old.err).toMatch(/warning.*--to/);
  expect(JSON.parse(readFileSync(JSON.parse(old.out).file, "utf8")).v).toBe(1);
  mkdirSync(join(a.root, ".stet", "agent"), { recursive: true });
  writeFileSync(join(a.root, ".stet", "agent", "self-declared.json"), JSON.stringify(a.cert));
  const c = new Client({ name: "t", version: "1" });
  await c.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", a.root], env }));
  try {
    const call = async (x: object) => ((await c.callTool({ name: "stet_deal_offer", arguments: { terms: TERMS, ...x } })).content as { text: string }[]).map((t) => JSON.parse(t.text));
    const [v2, more] = await call({ to_cert: b.cert });
    expect([v2.v, v2.to.agent, Object.keys(more)]).toEqual([2, b.id, ["file", "not_checked"]]);
    const [v1, warn] = await call({});
    expect(v1.v).toBe(1);
    expect(warn.warning).toMatch(/to_cert/);
  } finally {
    await c.close();
  }
});
