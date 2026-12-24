// F82, F175: a deal names each certificate by serial and hash. Two certificates with one serial are never mixed up.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { certSha, renewIntoState, selfDeclare, type AgentCert } from "./helpers/agentcert";
import { acceptCancel, cancelDeal, checkDealCerts, dealBundle, signedBody, verifyDeal, type Deal, type DealTerms } from "../src/deal";
import { sealWith, signWith } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { at, OFFICIAL, PASS, useHosts, world, type World } from "./helpers/registry-world";
import { acceptDeal, offerDeal } from "./helpers/deals";

let tmp: string;
let net: ReturnType<typeof useHosts> | undefined;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-do-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  net?.restore();
  net = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const TERMS: DealTerms = { action: "place_order", amount: "10.00", currency: "USD" } as DealTerms;

/** The same serial as `like`, self-declared and signed with the key of `root`. */
function twin(root: string, mine: AgentCert, serial: string): AgentCert {
  const { sig: _s, ...body } = { ...mine, serial } as AgentCert & Record<string, unknown>;
  return sealWith(folderPrivateKey(root), body as never) as unknown as AgentCert;
}

test("the online answer for one certificate is not used for another one with the same serial", async () => {
  const w = world(tmp);
  const [a, b, c] = [w.op("a", ["place_order"]), w.op("b", ["place_order"]), w.op("c", ["place_order"])];
  const [ca, real] = [w.issue(a), w.issue(b)];
  w.refresh();
  w.build();
  net = useHosts({ [OFFICIAL]: w.reg });
  const mine = twin(c.root, selfDeclare(c.root, c.req()), real.serial);
  const deal = acceptDeal(c.root, mine, offerDeal(a.root, ca, TERMS));
  for (const certs of [[real, mine, ca], [mine, real, ca]]) {
    const certChecks = await checkDealCerts(deal, certs, { roots: w.roots });
    expect(certChecks[certSha(ca)]).toMatchObject({ valid: true });
    expect(certChecks[certSha(real)]).toBeUndefined();
    const v = verifyDeal(deal, { certs, certChecks, roots: w.roots.roots });
    expect(v.parties[1]!.level).toBe("self_declared");
    expect(v.warnings.join("\n")).toContain(`${c.id}: self-declared certificate, not checked by Stet`);
  }
});

test("a revoked party certificate stays revoked with a self-declared twin in front", async () => {
  const w = world(tmp);
  const [a, b] = [w.op("a", ["place_order"]), w.op("b", ["place_order"])];
  const [ca, cb] = [w.issue(a), w.issue(b)];
  const deal = acceptDeal(b.root, cb, offerDeal(a.root, ca, TERMS));
  w.revoke(cb.serial);
  w.refresh();
  w.build();
  net = useHosts({ [OFFICIAL]: w.reg });
  const certs = [twin(b.root, selfDeclare(b.root, b.req()), cb.serial), cb, ca];
  const v = verifyDeal(deal, { certs, certChecks: await checkDealCerts(deal, certs, { roots: w.roots }), roots: w.roots.roots });
  expect(v.reasons).toContain("cert_not_valid_at_deal");
  expect(v.details.join("\n")).toContain("revoked");
});

test("a cancel record counts only with the key of the certificate that signed the deal", () => {
  const w = world(tmp);
  const [a, b, x] = [w.op("a", ["place_order"]), w.op("b", ["place_order"]), w.op("x", ["place_order"])];
  const [ca, cb] = [selfDeclare(a.root, a.req()), selfDeclare(b.root, b.req())];
  const deal = acceptDeal(b.root, cb, offerDeal(a.root, ca, TERMS));
  const other = selfDeclare(x.root, x.req());
  const fake = twin(x.root, { ...other, agent: { ...other.agent, id: cb.agent.id } }, cb.serial);
  const rec = cancelDeal(x.root, fake, deal, "not wanted");
  const v = verifyDeal(deal, { certs: [fake, cb, ca], records: [rec] });
  expect([v.status, v.reasons]).toEqual(["invalid", ["bad_cancel"]]);
  expect(verifyDeal(deal, { certs: [fake, cb, ca], records: [cancelDeal(b.root, cb, deal, "not wanted")] }).status).toBe("disputed");
});

// ---------- the issuer of a party's certificate, and signatures after a revocation ----------

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
/** A deal between two agents whose certificates Stet issued. `online`: the check of `deal` against the registry as it is now. */
function issuedDeal() {
  const w = world(tmp);
  const [a, b] = [w.op("a", ["place_order"]), w.op("b", ["place_order"])];
  const [ca, cb] = [w.issue(a), w.issue(b)];
  w.refresh();
  w.build();
  const deal = acceptDeal(b.root, cb, offerDeal(a.root, ca, TERMS));
  const online = async (d: Deal = deal, more: object = {}) => {
    w.build();
    net?.restore();
    net = useHosts({ [OFFICIAL]: w.reg });
    return verifyDeal(d, { certs: [ca, cb], certChecks: await checkDealCerts(d, [ca, cb], { roots: w.roots }), roots: w.roots.roots, ...more });
  };
  /** The same deal, each signature made again with another time. */
  const signedAt = (ta: string, tb: string): Deal => {
    const d = { ...deal, parties: deal.parties.map((p, i) => ({ ...p, ts: [ta, tb][i]! })) };
    return { ...d, parties: d.parties.map((p, i) => ({ ...p, sig: signWith(folderPrivateKey([a, b][i]!.root), signedBody(d, i)) })) };
  };
  return { w, a, b, ca, cb, deal, online, signedAt };
}
/** The issuer's document with the root of this test: the pinned roots are not used. */
const trust = (w: World) => ({ ...process.env, STET_TEST: "1", STET_TRUST_ROOTS: w.file(w.root.pem, "root.pem"), HOME: tmp, STET_REGISTRY: join(tmp, "nothing") }) as Record<string, string>;

test("a deal between two Stet-issued certificates: valid with the online check or with the issuer's document, and else a reason that says what is missing", async () => {
  const { w, ca, cb, deal, online } = issuedDeal();
  const o = { certs: [ca, cb], roots: w.roots.roots };
  const none = verifyDeal(deal, o);
  expect([none.status, none.reasons]).toEqual(["invalid", ["issuer_not_given"]]);
  expect(none.details[0]).toMatch(/--online.*--issuer <stet-issuer\.json>/);
  expect(verifyDeal(deal, { ...o, issuer: w.issuer() })).toMatchObject({ status: "valid", reasons: [] });
  expect(await online()).toMatchObject({ status: "valid", reasons: [] });
  // The document of another issuer, or a certificate that was changed, is no way around it.
  const other = world(tmp, "other");
  other.issue(other.op("x"));
  other.refresh();
  other.build();
  expect(verifyDeal(deal, { ...o, issuer: other.issuer() }).reasons).toEqual(["cert_not_valid_at_deal"]);
  const fake = { ...ca, operator: { ...ca.operator, legal_name: "Bank" } };
  const p = deal.parties[0]!;
  const forged = { ...deal, parties: [{ ...p, cert_sha256: certSha(fake) }, deal.parties[1]!] };
  expect(verifyDeal(forged, { ...o, certs: [fake, cb], issuer: w.issuer() }).reasons).toContain("cert_not_valid_at_deal");
});

test("stet deal verify --issuer and issuer_file over MCP: the same answer without the network", async () => {
  const { w, ca, cb, deal } = issuedDeal();
  const bundle = dealBundle(deal, [ca, cb]);
  const file = w.file(bundle, "bundle.json");
  const issuer = w.file(w.issuer(), "stet-issuer.json");
  const cli = (...args: string[]) => {
    const r = Bun.spawnSync(["bun", CLI, "deal", "verify", file, ...args], { env: trust(w), cwd: tmp });
    return [r.exitCode, JSON.parse(r.stdout.toString()).reasons];
  };
  expect(cli()).toEqual([1, ["issuer_not_given"]]);
  expect(cli("--issuer", issuer)).toEqual([0, []]);
  const c = new Client({ name: "t", version: "1" });
  await c.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", w.base], env: trust(w) }));
  try {
    const call = async (x: object) => (await c.callTool({ name: "stet_deal_verify", arguments: { deal: bundle, ...x } })) as { isError?: boolean; content: { text: string }[] };
    expect(JSON.parse((await call({})).content[0]!.text).reasons).toEqual(["issuer_not_given"]);
    expect(JSON.parse((await call({ issuer_file: "stet-issuer.json" })).content[0]!.text).status).toBe("valid");
    writeFileSync(join(tmp, "outside.json"), JSON.stringify(w.issuer()));
    expect(await call({ issuer_file: "../outside.json" })).toMatchObject({ isError: true });
  } finally {
    await c.close();
  }
});

test("a revocation and the times of a deal: the later signature counts, and an early time of a stolen key gives no valid deal", async () => {
  const { w, a, b, ca, cb, deal, online, signedAt } = issuedDeal();
  w.revoke(ca.serial, at(-1), "key_compromise");
  // Signed now: after the revocation.
  expect(await online()).toMatchObject({ status: "invalid", reasons: ["cert_not_valid_at_deal"] });
  // One signature before it, one after: the deal was complete only after it.
  expect(await online(signedAt(at(-3), at(0)))).toMatchObject({ status: "invalid", reasons: ["cert_not_valid_at_deal"] });
  // Both times are before it. The key of one side was stolen, and a time is only what the signer wrote.
  const back = signedAt(at(-3), at(-3));
  const v = await online(back);
  expect([v.status, v.reasons]).toEqual(["disputed", []]);
  expect(v.details.join("\n")).toMatch(/key_compromise.*nobody outside the deal saw it before the revocation/s);
  // The thief can also sign a consent: a cancel does not make it clear again.
  const cancel = cancelDeal(b.root, cb, back, "x");
  expect((await online(back, { records: [cancel, acceptCancel(a.root, ca, back, cancel)] })).status).toBe("disputed");
  expect(deal.parties).toHaveLength(2);
});

test("a revocation for another reason than the key, and a renewal, after the deal: the deal stands", async () => {
  const { w, a, ca, cb, online, signedAt } = issuedDeal();
  w.revoke(cb.serial, at(-1), "non_payment");
  const v = await online(signedAt(at(-3), at(-3)));
  expect(v.status).toBe("valid");
  expect(v.warnings.join("\n")).toMatch(/revoked at .* after the deal .* the deal stands/);
  expect((await online(signedAt(at(-3), at(0)))).status).toBe("invalid");
  // Renewed a day after the deal: the certificate was the current one when it signed.
  renewIntoState(w.state, ca.serial, a.req(), { reason: "scheduled", level: "verified", checks: PASS, priv: w.iss.priv, registry: `https://${OFFICIAL}`, issued: at(-2.5), days: 365 } as Parameters<typeof renewIntoState>[3]);
  w.refresh();
  const after = await online(signedAt(at(-3.5), at(-3.5))); // whole days apart, so the hour of the test run does not matter
  expect([after.status, after.reasons]).toEqual(["valid", []]);
  expect(after.warnings.join("\n")).toMatch(/renewed .* after the deal/);
  expect((await online(signedAt(at(-1.5), at(-1.5)))).reasons).toEqual(["cert_not_valid_at_deal"]);
});
