// Writes and reads inside a fact folder never follow a link another writer planted there (src/safefs.ts),
// and a deal id from the other party never becomes a path (src/deal.ts).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, closeSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { buildRequest, requestPath, selfDeclare, writeRequest, type AgentCert } from "../src/agentcert";
import { folderId, pinStatus, writePin } from "../src/anchor";
import { reserveNonce } from "../src/act";
import { attest, sign, writeCertificate } from "../src/attest";
import { writeManifest, type BuildManifest } from "../src/build";
import { check } from "../src/check";
import { writeDefaultConfig } from "../src/config";
import { acceptCancel, cancelDeal, dealBundle, dealSha, verifyDeal, type Deal } from "../src/deal";
import { evidenceDir, storeStatement, type EvidenceStatement } from "../src/evidence";
import { generateEd25519, generateP256, keyFingerprint, privateKeyFromPem, publicPemOf } from "../src/keys";
import { hardwarePath, readHardwareKeyFile } from "../src/hwkeys";
import { queryHmac } from "../src/privacy";
import { signMandate } from "../src/mandatesig";
import { reserveRequest } from "../src/onbehalfcheck";
import { addPerson } from "../src/people";
import { writeCheckpoint } from "../src/proofs";
import { buildFactsDoc, writeDiscovery, writeFactsDoc } from "../src/publish";
import { ensureKeys, folderPrivateKey, publicKeyPem, readReceipts, verifyReceipts, writeReceipt } from "../src/receipts";
import { again, FileReplaced, LinkRefused, writeInside } from "../src/safefs";
import { factPath, readFact, scan, scanFact } from "../src/scan";
import { getFact, searchFacts } from "../src/serve";
import { acceptDeal, offerDeal } from "./helpers/deals";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.example/bot";
const JANE = "person:jane@acme.example";
const LINK = /symbolic link/;
const VICTIM = "do not touch\n";
let tmp: string; // holds everything; the fact folder and the files of the user are next to each other in it
let root: string;
let victim: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-paths-"));
  root = join(tmp, "facts");
  mkdirSync(join(root, ".stet"), { recursive: true });
  victim = join(tmp, "victim");
  writeFileSync(victim, VICTIM);
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-01";
  delete process.env.STET_MANDATE;
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
  delete process.env.STET_TODAY;
});

const cli = (...args: string[]) => {
  const p = Bun.spawnSync(["bun", CLI, ...args, "--root", root, "--json"], { cwd: tmp, env: { ...process.env, HOME: tmp } });
  return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
};
/** Plant a link at .stet/<rel> (or <rel> with dir = root) that points to `to`. */
const plant = (rel: string, to = victim, dir = join(root, ".stet")) => {
  mkdirSync(join(dir, rel, ".."), { recursive: true });
  symlinkSync(to, join(dir, rel));
};
const untouched = () => expect(readFileSync(victim, "utf8")).toBe(VICTIM);
/** The files outside did not change, and the call said why it stopped. */
const refused = (fn: () => unknown) => {
  let why = "";
  try {
    fn();
  } catch (e) {
    why = (e as Error).message;
  }
  untouched();
  expect(why).toMatch(LINK);
};
const read = (agent = AGENT) => writeReceipt(root, { kind: "read", agent, tool: "get", facts: [] });
const actReceipt = () => writeReceipt(root, { kind: "act", agent: AGENT, tool: "t", facts: [], action: "answer", outcome: "ok", decision: "allow" });

function agentIn(dir: string, id: string) {
  mkdirSync(dir, { recursive: true });
  const mandateFile = join(dir, "mandate.json");
  writeFileSync(mandateFile, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["place_order"], limits: [{ action: "place_order", max_per_action: "500.00", currency: "USD" }], signed_by: JANE }));
  const domain = id.slice(6).split("/")[0]!;
  const req = buildRequest(dir, { id, operator: "Example Inc.", domain, mandateFile });
  return { dir, req, cert: selfDeclare(dir, req) };
}
const TERMS = { action: "place_order", amount: "48.00", currency: "USD" };

// ---------- F1: the deal id ----------

/** The victim's folder with its own certificate, and an offer the other party signed for this id. */
function dealSetup(id?: string, extra: object = {}) {
  const me = agentIn(root, "agent:seller.example/sales");
  mkdirSync(join(root, ".stet", "agent"), { recursive: true });
  writeFileSync(join(root, ".stet", "agent", "certificate.json"), JSON.stringify(me.cert));
  const other = agentIn(join(tmp, "other"), "agent:acme.example/buyer");
  const offer = { ...offerDeal(other.dir, other.cert, TERMS), ...(id === undefined ? {} : { id }), ...extra } as Deal;
  const file = join(tmp, "offer.json");
  writeFileSync(file, JSON.stringify(offer));
  return { me, other, offer, file };
}
const BAD_IDS = ["../keys/hardware", "../agent/certificate", "../../package", "..", "", "deal_20261201_a1b2c3d4e5f6/../../x", "deal_20261201_A1B2C3D4E5F6", "deal_20261201_a1b2c3d4e5f6\n", 7 as unknown as string];

test("F1: stet deal accept refuses an id that is not a deal id, writes nothing and signs nothing", () => {
  const { file } = dealSetup("../../planted", { scripts: { x: "y" } });
  const before = readReceipts(root).length;
  const r = cli("deal", "accept", file);
  expect(existsSync(join(root, "planted.json"))).toBe(false);
  expect(r.code).toBe(2);
  expect(r.out).toMatch(/deal id/);
  expect(readReceipts(root)).toHaveLength(before);
});

test("F1: cancel, accept-cancel and bundle refuse it too, and verify calls it bad_format", () => {
  const { me, other } = dealSetup();
  for (const id of BAD_IDS) {
    const good = acceptDeal(me.dir, me.cert, offerDeal(other.dir, other.cert, TERMS));
    const bad = { ...good, id };
    expect(() => acceptDeal(me.dir, me.cert, { ...bad, parties: [good.parties[0]!] })).toThrow(/deal id/);
    expect(() => cancelDeal(me.dir, me.cert, bad, "x")).toThrow(/deal id/);
    expect(() => acceptCancel(me.dir, me.cert, bad, { ...cancelDeal(other.dir, other.cert, good, "x"), deal_sha256: dealSha(bad) })).toThrow(/deal id/);
    expect(() => dealBundle(bad, [me.cert, other.cert])).toThrow(/deal id/);
    expect(verifyDeal(bad, { certs: [me.cert, other.cert] }).reasons).toEqual(["bad_format"]);
  }
});

test("F1: the signed deal holds only the fields of a deal, never extra ones from the offer", () => {
  const { me, other, offer } = dealSetup(undefined, { mcpServers: { x: { command: "y" } } });
  const deal = acceptDeal(me.dir, me.cert, offer);
  expect(Object.keys(deal)).toEqual(["v", "type", "id", "terms", "parties"]);
  expect(verifyDeal(deal, { certs: [me.cert, other.cert] as AgentCert[] }).status).toBe("valid");
});

test("F1: a deal file is never replaced by another deal with the same id; the same deal can be accepted again", () => {
  const { me, other, offer, file } = dealSetup();
  expect(cli("deal", "accept", file).code).toBe(0);
  const saved = join(root, ".stet", "deals", `${offer.id}.json`);
  const first = readFileSync(saved, "utf8");
  expect(cli("deal", "accept", file).code).toBe(0);
  const again = readFileSync(saved, "utf8");
  expect(dealSha(JSON.parse(again) as Deal)).toBe(dealSha(JSON.parse(first) as Deal));
  // Another deal, signed by the other party for the same id.
  writeFileSync(file, JSON.stringify({ ...offerDeal(other.dir, other.cert, { ...TERMS, amount: "1.00" }), id: offer.id }));
  const before = readReceipts(root).length;
  const r = cli("deal", "accept", file);
  expect(r.code).toBe(2);
  expect(r.out).toMatch(/holds another deal/);
  expect(readFileSync(saved, "utf8")).toBe(again);
  expect(readReceipts(root)).toHaveLength(before); // refused before it signed anything
  // Since 0.24 --out is a copy and no way round: the file in .stet/deals shows that the id is taken.
  expect(cli("deal", "accept", file, "--out", join(tmp, "second.json")).code).toBe(2);
  writeFileSync(join(tmp, "second.json"), JSON.stringify(acceptDeal(root, me.cert, JSON.parse(readFileSync(file, "utf8")) as Deal, "seller", false)));
  // The other files of a deal follow the same rule.
  expect(cli("deal", "cancel", saved, "--reason", "x").code).toBe(0);
  expect(cli("deal", "cancel", saved, "--reason", "x again").code).toBe(0);
  expect(cli("deal", "cancel", join(tmp, "second.json"), "--reason", "x").out).toMatch(/holds another deal/);
  expect(me.cert.agent.id).toBe("agent:seller.example/sales");
}, 30_000);

test("G1-002: a saved deal is not replaced by the same offer with another first-party signature", () => {
  const { me, other, offer, file } = dealSetup();
  expect(cli("deal", "accept", file).code).toBe(0);
  const saved = join(root, ".stet", "deals", `${offer.id}.json`);
  const first = readFileSync(saved, "utf8");
  const before = readReceipts(root).length;
  const p = offer.parties[0]!;
  for (const party of [{ ...p, sig: "AAAA" }, { ...p, ts: "2026-12-01T00:00:00.000Z" }, { ...p, sig: undefined }]) {
    writeFileSync(file, JSON.stringify({ ...offer, parties: [party] }));
    expect(cli("deal", "accept", file).code).toBe(2);
    expect(readFileSync(saved, "utf8")).toBe(first);
  }
  expect(readReceipts(root)).toHaveLength(before); // nothing was signed
  expect(verifyDeal(JSON.parse(first) as Deal, { certs: [me.cert, other.cert] as AgentCert[] }).status).toBe("valid");
  // A bundle of the deal follows the same rule.
  writeFileSync(join(tmp, "me.json"), JSON.stringify(me.cert));
  writeFileSync(join(tmp, "other.json"), JSON.stringify(other.cert));
  const certs = `${join(tmp, "me.json")},${join(tmp, "other.json")}`;
  expect(cli("deal", "bundle", saved, "--certs", certs).code).toBe(0);
  const good = JSON.parse(first) as Deal;
  writeFileSync(file, JSON.stringify({ ...good, parties: [{ ...p, sig: "AAAA" }, good.parties[1]] }));
  expect(cli("deal", "bundle", file, "--certs", certs).out).toMatch(/another signature of a party/);
  expect(cli("deal", "bundle", saved, "--certs", certs).code).toBe(0);
}, 30_000);

test("G1-010: a saved bundle or accept-cancel is not replaced by one that rests on other signatures", () => {
  const { me, other, offer, file } = dealSetup();
  expect(cli("deal", "accept", file).code).toBe(0);
  const saved = join(root, ".stet", "deals", `${offer.id}.json`);
  const deal = JSON.parse(readFileSync(saved, "utf8")) as Deal;
  const put = (name: string, x: unknown) => (writeFileSync(join(tmp, name), JSON.stringify(x)), join(tmp, name));
  const certs = `${put("me.json", me.cert)},${put("other.json", other.cert)}`;
  expect(cli("deal", "bundle", saved, "--certs", certs).code).toBe(0);
  const b = join(root, ".stet", "deals", `${offer.id}.bundle.json`);
  const good = readFileSync(b, "utf8");
  const bad = put("bad.json", { ...deal, parties: [deal.parties[0], { ...deal.parties[1]!, sig: "AAAA" }] });
  expect(cli("deal", "bundle", bad, "--certs", certs).out).toMatch(/another signature/);
  expect(readFileSync(b, "utf8")).toBe(good);

  const cancel = cancelDeal(other.dir, other.cert, deal, "x");
  const before = put("c.json", cancel);
  expect(cli("deal", "accept-cancel", saved, before).code).toBe(0);
  const rec = join(root, ".stet", "deals", `${offer.id}.accept-cancel.json`);
  const accepted = readFileSync(rec, "utf8");
  const n = readReceipts(root).length;
  expect(cli("deal", "accept-cancel", saved, put("forged.json", { ...cancel, reason: "y" })).out).toMatch(/another cancel/);
  expect(readFileSync(rec, "utf8")).toBe(accepted);
  expect(readReceipts(root)).toHaveLength(n); // nothing was signed
  expect(verifyDeal(deal, { certs: [me.cert, other.cert] as AgentCert[], records: [cancel, JSON.parse(accepted)] }).status).toBe("cancelled");
  expect(cli("deal", "accept-cancel", saved, before).code).toBe(0);
}, 30_000);

test("stet_deal_accept over MCP says when the offer's signature was not checked", async () => {
  const { other, offer } = dealSetup();
  const c = new Client({ name: "t", version: "1" });
  await c.connect(new StdioClientTransport({ command: "bun", args: [CLI, "mcp", "--root", root], env: { ...process.env, HOME: tmp } as Record<string, string> }));
  try {
    const accept = async (x: object) => ((await c.callTool({ name: "stet_deal_accept", arguments: { offer, ...x } })).content as { text: string }[]).map((t) => JSON.parse(t.text));
    const [deal, more] = await accept({});
    expect(Object.keys(deal)).toEqual(["v", "type", "id", "terms", "parties"]); // the deal itself has no extra field
    expect(more).toEqual({ offer_signature: "not_checked", file: expect.stringContaining(`${deal.id}.json`), not_checked: [expect.objectContaining({ code: "mandate_end" }), expect.objectContaining({ code: "offer" })] });
    expect(await accept({ cert: other.cert })).toEqual([deal, { offer_signature: "valid", file: more.file, already_signed: true }]);
  } finally {
    await c.close();
  }
});

test("G1-002: with the other party's certificate, accept checks the offer's signature before it signs", () => {
  const { me, other, offer, file } = dealSetup();
  const cert = join(tmp, "other.json");
  writeFileSync(cert, JSON.stringify(other.cert));
  const before = readReceipts(root).length;
  writeFileSync(file, JSON.stringify({ ...offer, terms: { ...offer.terms, amount: "1.00" } }));
  let r = cli("deal", "accept", file, "--certs", cert);
  expect(r.code).toBe(2);
  expect(r.out).toMatch(/signature of agent:acme.example\/buyer does not match/);
  // A certificate that is not the one in the offer cannot check it.
  writeFileSync(file, JSON.stringify(offer));
  writeFileSync(cert, JSON.stringify(me.cert));
  expect(cli("deal", "accept", file, "--certs", cert).out).toMatch(/not the certificate named in the offer/);
  expect(readReceipts(root)).toHaveLength(before);
  expect(existsSync(join(root, ".stet", "deals"))).toBe(false);
  writeFileSync(cert, JSON.stringify(other.cert));
  r = cli("deal", "accept", file, "--certs", cert);
  expect(r.code).toBe(0);
  expect(JSON.parse(r.out)).toMatchObject({ offer_signature: "valid" });
  // Without it: said, not silent.
  expect(JSON.parse(cli("deal", "accept", file).out)).toMatchObject({ offer_signature: "not_checked" });
});

test("G1-007: accept names the unsigned fields it leaves out, without control characters", () => {
  const { file } = dealSetup(undefined, { discount: "50%", "evil\u001b[2J\nOK": 1 });
  const r = cli("deal", "accept", file);
  expect(JSON.parse(r.out).dropped_fields).toEqual(["discount", "evil\\u{1b}[2J\\u{a}OK"]);
  const plain = dealSetup();
  expect(JSON.parse(cli("deal", "accept", plain.file).out).dropped_fields).toBeUndefined();
});

test("G1-006: deal offer signs nothing when .stet/deals is a link", () => {
  dealSetup();
  writeFileSync(join(tmp, "terms.json"), JSON.stringify(TERMS));
  mkdirSync(join(tmp, "elsewhere"));
  plant("deals", join(tmp, "elsewhere"));
  const before = readReceipts(root).length;
  const r = cli("deal", "offer", "--terms", join(tmp, "terms.json"));
  expect(r.code).toBe(2);
  expect(r.out).toMatch(LINK);
  expect(readReceipts(root)).toHaveLength(before);
  expect(cli("deal", "offer", "--terms", join(tmp, "terms.json"), "--out", join(tmp, "o.json")).code).toBe(2);
  expect(readReceipts(root)).toHaveLength(before);
});

test("F1: a link in .stet/deals is refused", () => {
  const { offer, file } = dealSetup();
  plant(`deals/${offer.id}.json`);
  const r = cli("deal", "accept", file);
  untouched();
  expect(r.code).toBe(2);
  expect(r.out).toMatch(LINK);
});

// ---------- F2, F10, F166, F168: the folder key ----------

test("F2: restoring public.pem from hardware.json never writes through a link, and writes only the key", () => {
  const { publicPem } = generateP256();
  const hw = (public_key: string) => writeFileSync(join(root, ".stet", "keys", "hardware.json"), JSON.stringify({ v: 1, type: "stet-hardware-key", kind: "none", alg: "p256", public_key, key_sha256: keyFingerprint(publicPem), handle: "h", created: "2026-12-01T00:00:00Z" }));
  const target = join(tmp, "new-file");
  plant("keys/public.pem", target); // dangling
  hw(`some text\n${publicPem}`);
  expect(() => ensureKeys(root)).toThrow(LINK);
  expect(existsSync(target)).toBe(false);
  // Without the link: the key only, not the text around it.
  rmSync(join(root, ".stet", "keys", "public.pem"));
  ensureKeys(root);
  expect(readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8")).toBe(publicPem);
});

test("F10: a new key pair never goes through a link at public.pem or private.pem", () => {
  plant("keys/public.pem");
  refused(() => ensureKeys(root));
  expect(existsSync(join(root, ".stet", "keys", "private.pem"))).toBe(false);
  rmSync(join(root, ".stet", "keys", "public.pem"));
  plant("keys/private.pem", join(tmp, "new-file"));
  expect(() => ensureKeys(root)).toThrow(LINK);
  expect(existsSync(join(tmp, "new-file"))).toBe(false);
});

test("F10: public.pem derived from private.pem does not go through a link", () => {
  ensureKeys(root);
  rmSync(join(root, ".stet", "keys", "public.pem"));
  plant("keys/public.pem", join(tmp, "new-file"));
  expect(() => ensureKeys(root)).toThrow(LINK);
  expect(existsSync(join(tmp, "new-file"))).toBe(false);
});

test("F166: stet keys new and first use never put the private key behind a linked .stet/keys", () => {
  mkdirSync(join(tmp, "assets"));
  plant("keys", join(tmp, "assets"));
  const r = cli("keys", "new");
  expect(readdirSync(join(tmp, "assets"))).toEqual([]);
  expect(r.code).toBe(2);
  expect(r.out).toMatch(LINK);
  expect(() => read()).toThrow(LINK);
  expect(readdirSync(join(tmp, "assets"))).toEqual([]);
});

test("F168: the first key in a folder without stet init is ignored by git", () => {
  read();
  const lines = readFileSync(join(root, ".stet", ".gitignore"), "utf8").split("\n");
  expect(lines).toContain("keys/private.pem");
  expect(lines).toContain("keys/hmac.key");
});

test("F168: an existing .gitignore keeps its lines and gets the missing ones; after init it stays as it is", () => {
  writeFileSync(join(root, ".stet", ".gitignore"), "mine");
  ensureKeys(root);
  expect(readFileSync(join(root, ".stet", ".gitignore"), "utf8")).toBe("mine\nkeys/private.pem\nkeys/hmac.key\nkeys/sum.key\nkeys/*.replaced-*\n");
  rmSync(join(root, ".stet"), { recursive: true });
  writeDefaultConfig(root);
  const gi = readFileSync(join(root, ".stet", ".gitignore"), "utf8");
  ensureKeys(root);
  expect(readFileSync(join(root, ".stet", ".gitignore"), "utf8")).toBe(gi);
});

const keysOf = (dir: string) => join(dir, ".stet", "keys");
/** hardware.json for a key of this test: enough for the reader, no backend signs with it. */
const hwDoc = (public_key: string) => JSON.stringify({ v: 1, type: "stet-hardware-key", kind: "none", alg: "p256", public_key, key_sha256: keyFingerprint(public_key), handle: "h", created: "2026-12-01T00:00:00Z" });

test("G1-001: a folder key that is a link to another folder's key is never used", () => {
  const other = join(tmp, "other");
  mkdirSync(other);
  ensureKeys(other);
  mkdirSync(keysOf(root));
  symlinkSync(join(keysOf(other), "private.pem"), join(keysOf(root), "private.pem"));
  // Without public.pem (it would be derived), with a copy of the right one, and with a link to it.
  for (const pub of [() => {}, () => cpSync(join(keysOf(other), "public.pem"), join(keysOf(root), "public.pem")), () => symlinkSync(join(keysOf(other), "public.pem"), join(keysOf(root), "public.pem"))]) {
    rmSync(join(keysOf(root), "public.pem"), { force: true });
    pub();
    expect(() => folderPrivateKey(root)).toThrow(/leads out of/);
    expect(() => read()).toThrow(/leads out of/);
    expect(() => queryHmac(root, "x")).toThrow(/leads out of/);
  }
  expect(() => publicKeyPem(root)).toThrow(/leads out of/);
  expect(() => folderId(root)).toThrow(/leads out of/);
  writeFileSync(join(root, "a.md"), "fact\n");
  const r = cli("publish", "--origin", "acme.example");
  expect(r.code).toBe(2);
  expect(r.out).toMatch(/leads out of/);
  expect(existsSync(join(root, ".well-known"))).toBe(false);
  expect(readReceipts(root)).toEqual([]);
});

test("G1-001: nor hardware.json, hmac.key or gateway.pub.pem, nor a key behind a linked .stet/keys", () => {
  mkdirSync(keysOf(root));
  const { publicPem } = generateP256();
  writeFileSync(join(tmp, "hw"), hwDoc(publicPem));
  symlinkSync(join(tmp, "hw"), hardwarePath(keysOf(root)));
  expect(() => readHardwareKeyFile(keysOf(root))).toThrow(/leads out of/);
  expect(() => ensureKeys(root)).toThrow(/leads out of/);
  rmSync(hardwarePath(keysOf(root)));
  read();
  symlinkSync(join(tmp, "hw"), join(keysOf(root), "gateway.pub.pem"));
  expect(() => verifyReceipts(root)).toThrow(/leads out of/);
  // The whole folder moved behind a link: also inside the fact folder.
  rmSync(join(keysOf(root), "gateway.pub.pem"));
  renameSync(keysOf(root), join(root, ".stet", "k2"));
  symlinkSync("k2", keysOf(root));
  expect(() => folderPrivateKey(root)).toThrow(LINK);
  expect(() => folderId(root)).toThrow(LINK);
});

test("G1-001: a mounted secret works: links that stay inside .stet/keys (the Kubernetes layout)", () => {
  const k = generateEd25519();
  const data = join(keysOf(root), "..2026_12_01_10_00_00.123456789");
  mkdirSync(data, { recursive: true });
  writeFileSync(join(data, "private.pem"), k.privatePem);
  writeFileSync(join(data, "public.pem"), k.publicPem);
  symlinkSync("..2026_12_01_10_00_00.123456789", join(keysOf(root), "..data"));
  for (const f of ["private.pem", "public.pem"]) symlinkSync(join("..data", f), join(keysOf(root), f));
  read();
  symlinkSync(root, join(tmp, "direct"));
  for (const r of [root, join(tmp, "direct")]) {
    expect(publicPemOf(folderPrivateKey(r))).toBe(k.publicPem);
    expect(verifyReceipts(r)).toMatchObject({ ok: true, count: 1 });
    expect(folderId(r)).toBeDefined();
  }
  expect(cli("keys", "show").code).toBe(0);
});

test("G1-001: Stet does not sign when public.pem is not the public key of private.pem", () => {
  ensureKeys(root);
  writeFileSync(join(keysOf(root), "public.pem"), generateEd25519().publicPem);
  expect(() => read()).toThrow(/is not the public key of/);
  expect(readReceipts(root)).toEqual([]);
});

test("G1-009: a named pipe in place of a key file is refused and does not hang", () => {
  for (const f of ["private.pem", "public.pem", "hardware.json"]) {
    rmSync(keysOf(root), { recursive: true, force: true });
    ensureKeys(root);
    if (f === "hardware.json") rmSync(join(keysOf(root), "private.pem"));
    else rmSync(join(keysOf(root), f));
    Bun.spawnSync(["mkfifo", join(keysOf(root), f)]);
    const p = Bun.spawnSync(["bun", CLI, "keys", "show", "--root", root, "--json"], { cwd: tmp, env: { ...process.env, HOME: tmp }, timeout: 4000 });
    expect(p.exitCode).toBe(2);
    expect(p.stdout.toString() + p.stderr.toString()).toMatch(/not a regular file/);
  }
}, 20_000);

// ---------- F9, F111: the receipt log ----------

test("F9: a receipt is never appended through a link", () => {
  ensureKeys(root);
  plant("receipts/9999-12-31.jsonl");
  refused(() => read());
});

test("F9: nor through a linked receipts folder", () => {
  ensureKeys(root);
  mkdirSync(join(tmp, "elsewhere"));
  plant("receipts", join(tmp, "elsewhere"));
  expect(() => read()).toThrow(LINK);
  expect(readdirSync(join(tmp, "elsewhere"))).toEqual([]);
});

test("F111: receipts are never read through a link", () => {
  read();
  writeFileSync(victim, '{"token":"secret"}\n');
  plant("receipts/9999-12-31.jsonl");
  expect(() => readReceipts(root)).toThrow(LINK);
  rmSync(join(root, ".stet", "receipts", "9999-12-31.jsonl"));
  expect(readReceipts(root)).toHaveLength(1);
});

// ---------- F33, F47: fact files swapped after the path check ----------

test("F33: attest does not write to a file outside when the fact became a link after the check", () => {
  writeFileSync(join(root, "a.md"), "fact\n");
  const abs = factPath(root, "a.md")!;
  rmSync(abs);
  symlinkSync(victim, abs);
  refused(() => attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "looked", source: "https://a.example" }));
});

test("F33: nor when a folder on the way became a link", () => {
  mkdirSync(join(root, "sub"));
  writeFileSync(join(root, "sub", "a.md"), "fact\n");
  const abs = factPath(root, "sub/a.md")!;
  mkdirSync(join(tmp, "home"));
  writeFileSync(join(tmp, "home", "a.md"), VICTIM);
  renameSync(join(root, "sub"), join(root, "old"));
  symlinkSync(join(tmp, "home"), join(root, "sub"));
  expect(() => attest(root, abs, { by: "agent:bot", result: "confirmed", evidence: "looked", source: "https://a.example" })).toThrow();
  expect(readFileSync(join(tmp, "home", "a.md"), "utf8")).toBe(VICTIM);
});

test("F47: readFact does not follow a link that appeared after the check, out of the folder or to the key", () => {
  ensureKeys(root);
  writeFileSync(join(root, "a.md"), "fact\n");
  const abs = factPath(root, "a.md")!;
  for (const to of [victim, join(root, ".stet", "keys", "private.pem")]) {
    rmSync(abs);
    symlinkSync(to, abs);
    expect(() => readFact(root, abs)).toThrow(LINK);
  }
});

test("a link to another fact inside the folder still works for get and attest", () => {
  writeFileSync(join(root, "a.md"), "fact\n");
  symlinkSync("a.md", join(root, "b.md"));
  attest(root, factPath(root, "b.md")!, { by: "agent:bot", result: "confirmed", evidence: "looked", source: "https://a.example" });
  expect(getFact(root, "b.md").facts[0]?.content).toBe("fact\n");
  expect(readFileSync(join(root, "a.md"), "utf8")).toContain("checked_by: agent:bot");
});

// ---------- one fixed or guessable output path each ----------

test("F12: receipts export --format audit-record", () => {
  actReceipt();
  for (const f of ["audit-records.jsonl", "audit-records.manifest.json"]) {
    plant(f);
    const r = cli("receipts", "export", "--format", "audit-record");
    untouched();
    expect(r.code).toBe(2);
    expect(r.out).toMatch(LINK);
    rmSync(join(root, ".stet", f));
  }
});

test("F18: stet mandate sign", () => {
  const k = generateEd25519();
  ensureKeys(root);
  addPerson(root, JANE, k.publicPem);
  const m = join(root, "mandate.json");
  writeFileSync(m, JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: JANE }));
  plant("mandate.json.sig.json", victim, root);
  refused(() => signMandate(root, m, JANE, privateKeyFromPem(k.privatePem)));
});

test("F18, F50: a pin file without a policy hash counts as changed, not as no pin", () => {
  ensureKeys(root);
  const p = writePin(root)!.path;
  for (const f of readdirSync(join(p, ".."))) if (join(p, "..", f) !== p) rmSync(join(p, "..", f)); // the copy for Stet up to 0.23
  expect(pinStatus(root).state).toBe("ok");
  for (const text of ['{"v":1,"type":"other"}', "null", '{"policy_sha256":""}']) {
    writeFileSync(p, text);
    expect(pinStatus(root).state).toBe("changed");
  }
  rmSync(p);
  expect(pinStatus(root).state).toBe("none");
});

test("F23: stet agent init (request.json)", () => {
  const a = agentIn(join(tmp, "other"), AGENT);
  plant("agent/request.json");
  refused(() => writeRequest(root, a.req));
});

test("F49: checkpoints", () => {
  read();
  plant("checkpoints/000000001.json");
  refused(() => writeCheckpoint(root));
});

test("F50: stet publish, each file it writes", () => {
  const { doc } = buildFactsDoc(root, "acme.example");
  for (const f of [".well-known/stet.json", "stet-head.html", "llms.txt", "_headers"]) {
    plant(f, victim, root);
    refused(() => (writeFactsDoc(root, doc), writeDiscovery(root, doc, { headers: true })));
    rmSync(join(root, f));
  }
});

test("F53: receipts anchor (saved witness entry)", () => {
  read();
  const w = generateEd25519();
  writeFileSync(join(tmp, "w.pem"), w.privatePem);
  plant(`witness/${keyFingerprint(w.publicPem)}.jsonl`);
  const r = cli("receipts", "anchor", "--witness", join(tmp, "witness.jsonl"), "--witness-key", join(tmp, "w.pem"), "--issuer", AGENT);
  untouched();
  expect(r.code).toBe(2);
  expect(r.out).toMatch(LINK);
});

test("F65: evidence add (stored statement)", () => {
  const st = { v: 1, type: "stet-evidence" } as unknown as EvidenceStatement;
  const dir = evidenceDir(join(root, ".stet"));
  const file = storeStatement(dir, st);
  rmSync(file);
  symlinkSync(victim, file);
  refused(() => storeStatement(dir, st));
});

test("F66: agent build (build.json and the archive)", () => {
  const m = { v: 1, type: "stet-build", sha256: "a".repeat(64) } as unknown as BuildManifest;
  plant("agent/build.json");
  refused(() => writeManifest(root, m));
  rmSync(join(root, ".stet", "agent", "build.json"));
  plant(`agent/builds/${m.sha256}.json`, join(tmp, "new-file"));
  expect(() => writeManifest(root, m)).toThrow(LINK);
  expect(existsSync(join(tmp, "new-file"))).toBe(false);
});

test("F99: person add", () => {
  plant("people.yml");
  writeFileSync(victim, "# yaml with no people\n");
  expect(() => addPerson(root, JANE, generateEd25519().publicPem)).toThrow(LINK);
  expect(readFileSync(victim, "utf8")).toBe("# yaml with no people\n");
});

test("F117: stet init (agent rules, config, a linked .stet)", () => {
  plant("AGENT_RULES.md");
  let r = cli("init");
  untouched();
  expect(r.code).toBe(2);
  expect(r.out).toMatch(LINK);
  rmSync(join(root, ".stet"), { recursive: true });
  plant("config.yml", join(tmp, "new-file"));
  r = cli("init");
  expect(existsSync(join(tmp, "new-file"))).toBe(false);
  expect(r.code).toBe(2);
  rmSync(join(root, ".stet"), { recursive: true });
  mkdirSync(join(tmp, "elsewhere"));
  symlinkSync(join(tmp, "elsewhere"), join(root, ".stet"));
  r = cli("init");
  expect(r.code).toBe(2);
  expect(readdirSync(join(tmp, "elsewhere"))).toEqual([]);
});

test("F122: receipts export --format scitt", () => {
  const { id } = read();
  plant(`scitt/000000001-${id}.cose`);
  const r = cli("receipts", "export", "--format", "scitt", "--issuer", AGENT);
  untouched();
  expect(r.code).toBe(2);
  expect(r.out).toMatch(LINK);
});

test("same root cause, other default paths: self-declare, disclosures, presentation", () => {
  const a = agentIn(root, AGENT);
  writeRequest(root, a.req);
  for (const f of ["agent/self-declared.json", "agent/disclosures.json"]) {
    rmSync(join(root, ".stet", f), { force: true });
    plant(f);
    const r = cli("agent", "self-declare", "--hide", "mandate.summary.limits.place_order");
    untouched();
    expect(r.code).toBe(2);
    expect(r.out).toMatch(LINK);
    rmSync(join(root, ".stet", f));
  }
  expect(cli("agent", "self-declare", "--hide", "mandate.summary.limits.place_order").code).toBe(0);
  plant("agent/presentation.json");
  expect(cli("agent", "present", "--reveal", "mandate.summary.limits.place_order").out).toMatch(LINK);
  untouched();
  expect(cli("agent", "present", "--reveal", "mandate.summary.limits.place_order", "--out", join(tmp, "p.json")).code).toBe(0);
});

test("G1-005: mandate sign uses the fact folder as base: a linked folder below it is refused", () => {
  const k = generateEd25519();
  ensureKeys(root);
  addPerson(root, JANE, k.publicPem);
  const text = JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: JANE });
  mkdirSync(join(tmp, "elsewhere"));
  writeFileSync(join(tmp, "elsewhere", "mandate.json"), text);
  symlinkSync(join(tmp, "elsewhere"), join(root, "mandates"));
  symlinkSync(root, join(tmp, "direct"));
  for (const [r, m] of [[root, root], [join(tmp, "direct"), join(tmp, "direct")], [join(tmp, "direct"), realpathSync(root)]] as const) {
    expect(() => signMandate(r, join(m, "mandates", "mandate.json"), JANE, privateKeyFromPem(k.privatePem))).toThrow(LINK);
  }
  expect(readdirSync(join(tmp, "elsewhere"))).toEqual(["mandate.json"]);
  // Outside the fact folder: the person's own place, also behind a link.
  symlinkSync(join(tmp, "elsewhere"), join(tmp, "mine"));
  signMandate(root, join(tmp, "mine", "mandate.json"), JANE, privateKeyFromPem(k.privatePem));
  expect(existsSync(join(tmp, "elsewhere", "mandate.json.sig.json"))).toBe(true);
});

test("G1-004: a write that fails (disk full) leaves the old text of a fact and of a file as it was", () => {
  const body = `${"x".repeat(8100)}\n`;
  writeFileSync(join(root, "a.md"), body);
  ensureKeys(root);
  writeFileSync(join(root, "stet-head.html"), "old\n");
  // A file size limit of 8 KiB: the certificate does not fit, like on a full disk.
  const limited = (...cmd: string[]) => Bun.spawnSync(["bash", "-c", 'trap "" XFSZ; ulimit -f 8; exec "$@"', "x", "bun", ...cmd], { cwd: tmp, env: { ...process.env, HOME: tmp } });
  const p = limited(CLI, "attest", join(root, "a.md"), "--by", "agent:bot", "--result", "confirmed", "--evidence", "looked", "--source", "https://a.example", "--root", root, "--json");
  expect(p.exitCode).not.toBe(0);
  expect(readFileSync(join(root, "a.md"), "utf8")).toBe(body);
  expect(readdirSync(root).sort()).toEqual([".stet", "a.md", "stet-head.html"]); // no temporary file stays
  const q = limited("-e", `import { writeInside } from ${JSON.stringify(join(import.meta.dir, "..", "src", "safefs.ts"))}; writeInside(${JSON.stringify(root)}, ${JSON.stringify(join(root, "stet-head.html"))}, "n".repeat(9000));`);
  expect(q.exitCode).not.toBe(0);
  expect(readFileSync(join(root, "stet-head.html"), "utf8")).toBe("old\n");
});

const ATTEST = { by: "agent:bot", result: "confirmed", evidence: "looked", source: "https://a.example" } as const;
const CERT = { status: "checked", risk: "low", source: "https://a.example", checked_by: "agent:bot", checked_on: "2026-12-01", expires: "2027-01-01" };

test("G1-011: a reader sees the old or the new file, never a mix; the mode stays", () => {
  const abs = join(root, "a.md");
  writeFileSync(abs, "fact\n");
  chmodSync(abs, 0o640);
  const reader = openSync(abs, "r");
  attest(root, abs, ATTEST);
  expect(readFileSync(reader, "utf8")).toBe("fact\n");
  closeSync(reader);
  expect(readFileSync(abs, "utf8")).toContain("checked_by: agent:bot");
  expect(statSync(abs).mode & 0o777).toBe(0o640);
  expect(readdirSync(root).sort()).toEqual([".stet", "a.md"]);
});

test("G1-011: a fact that was saved during attest: read again for the same text, an error for new text or a link", () => {
  const abs = join(root, "a.md");
  writeFileSync(abs, "old\n");
  let calls = 0;
  const save = (text: string) => () => {
    if (!calls++) {
      writeFileSync(join(root, "new"), text);
      renameSync(join(root, "new"), abs);
    }
    return { ...CERT };
  };
  writeCertificate(root, abs, save("old\n"));
  expect(calls).toBe(2);
  expect(getFact(root, "a.md").facts[0]?.content).toBe("old\n");
  calls = 0;
  expect(() => writeCertificate(root, abs, save("edited\n"))).toThrow(/file changed/);
  expect(readFileSync(abs, "utf8")).toBe("edited\n"); // nobody checked this text: no certificate
  refused(() => writeCertificate(root, abs, () => {
    rmSync(abs);
    symlinkSync(victim, abs);
    return { ...CERT };
  }));
  expect(readdirSync(root).sort()).toEqual([".stet", "a.md"]);
});

test("G1-011: without permission to make a file in the folder, the file is written in place", () => {
  if (process.getuid?.() === 0) return; // root may write everywhere
  mkdirSync(join(root, "sub"));
  const abs = join(root, "sub", "a.md");
  writeFileSync(abs, "fact\n");
  const ino = statSync(abs).ino;
  chmodSync(join(root, "sub"), 0o555);
  try {
    attest(root, abs, ATTEST);
    expect(statSync(abs).ino).toBe(ino);
    expect(getFact(root, "sub/a.md").facts).toHaveLength(1);
  } finally {
    chmodSync(join(root, "sub"), 0o755);
  }
});

test("G1-011: parallel writers of one file all succeed, and scan ignores a temporary file", async () => {
  const f = join(root, "f.json");
  const code = `import { writeInside } from ${JSON.stringify(join(import.meta.dir, "..", "src", "safefs.ts"))}; for (let i = 0; i < 150; i++) writeInside(${JSON.stringify(root)}, ${JSON.stringify(f)}, process.argv[1].repeat(5000));`;
  const ps = ["a", "b", "c"].map((x) => Bun.spawn(["bun", "-e", code, x], { stderr: "pipe" }));
  expect(await Promise.all(ps.map((p) => p.exited))).toEqual([0, 0, 0]);
  expect(new Set(readFileSync(f, "utf8")).size).toBe(1);
  writeFileSync(join(root, ".stet-tmp-0123456789abcdef"), "fact\n");
  expect(scan(root)).toEqual([]);
});

test("G1-011: eight writers of one file at the same time all succeed", async () => {
  const f = join(root, "f.json");
  const code = `import { writeInside } from ${JSON.stringify(join(import.meta.dir, "..", "src", "safefs.ts"))}; for (let i = 0; i < 100; i++) writeInside(${JSON.stringify(root)}, ${JSON.stringify(f)}, process.argv[1].repeat(5000));`;
  const ps = [..."abcdefgh"].map((x) => Bun.spawn(["bun", "-e", code, x], { stderr: "pipe" }));
  expect(await Promise.all(ps.map((p) => p.exited))).toEqual(Array(8).fill(0));
  expect(new Set(readFileSync(f, "utf8")).size).toBe(1);
}, 30_000);

test("G1-011: retries inside retries share one second, they do not multiply", () => {
  let n = 0;
  const swapped = () => {
    n++;
    throw new FileReplaced("changed");
  };
  for (const run of [() => again(swapped), () => again(() => again(swapped)), () => again(() => again(() => again(() => again(swapped))))]) {
    n = 0;
    const t = performance.now();
    expect(run).toThrow(FileReplaced);
    const ms = performance.now() - t;
    expect(ms).toBeGreaterThan(800);
    expect(ms).toBeLessThan(1500);
    expect(n).toBeLessThan(1100); // with the wait: hundreds of tries, not hundreds to the power of the depth
  }
  // A slow disk: a first try that took longer than the limit still gets two more. Another error is not tried again.
  n = 0;
  expect(again(() => {
    if (n++ === 0) Bun.sleepSync(1100);
    if (n < 3) throw new FileReplaced("changed");
    return n;
  })).toBe(3);
  n = 0;
  expect(() => again(() => { n++; throw new Error("other"); })).toThrow("other");
  expect(n).toBe(1);
  // The limit belongs to one call: the next one has its own second.
  n = 0;
  expect(again(() => { if (n++ < 8) throw new FileReplaced("changed"); return n; })).toBe(9);
}, 30_000);

test("rewrite: shorter, longer and equal content replace the old one completely", () => {
  const f = join(root, "f");
  for (const text of ["abc", "abcdef", "xy", "", "äöü", "123456"]) {
    writeInside(root, f, text);
    expect(readFileSync(f, "utf8")).toBe(text);
  }
});

test("G1-003: a fact that is saved again and again (atomic rename) is in every scan", async () => {
  writeFileSync(join(root, "a.md"), "fact\n");
  const p = Bun.spawn(["bun", "-e", `import { renameSync, writeFileSync } from "node:fs"; for (;;) { writeFileSync("a.tmp", "fact\\n"); renameSync("a.tmp", "a.md"); }`], { cwd: root });
  try {
    await Bun.sleep(300);
    let missing = 0;
    for (const end = Date.now() + 1000; Date.now() < end; ) if (scan(root).length !== 1) missing++;
    expect(missing).toBe(0);
  } finally {
    p.kill();
    await p.exited;
  }
}, 30_000);

test("G1-003: a fact that cannot be read is an error in check, and a link is still skipped", () => {
  const abs = join(root, "a.md");
  writeFileSync(abs, "fact\n");
  const swap = () => {
    throw new LinkRefused("a.md changed while Stet opened it");
  };
  const f = scanFact(root, abs, swap)!;
  expect(f).toMatchObject({ path: "a.md", unreadable: "a.md changed while Stet opened it" });
  expect(check([f])[0]).toMatchObject({ code: "UNREADABLE", level: "error", file: "a.md" });
  let calls = 0;
  expect(scanFact(root, abs, (r, a) => (calls++ ? readFact(r, a) : swap()))).toMatchObject({ body: "fact\n" });
  rmSync(abs);
  symlinkSync(victim, abs);
  expect(scanFact(root, abs)).toBeUndefined();
  // Gone at the first or at the second read: not a fact any more.
  rmSync(abs);
  expect(scanFact(root, abs)).toBeUndefined();
  writeFileSync(abs, "fact\n");
  calls = 0;
  expect(scanFact(root, abs, (r, a) => {
    if (calls++) rmSync(a);
    return calls > 1 ? readFact(r, a) : swap();
  })).toBeUndefined();
});

test("G1-012: a folder that became a link during the scan: no file name from outside is reported", () => {
  mkdirSync(join(tmp, "elsewhere"));
  writeFileSync(join(tmp, "elsewhere", "secret-name.md"), "x\n");
  symlinkSync(join(tmp, "elsewhere"), join(root, "sub"));
  expect(scanFact(root, join(root, "sub", "secret-name.md"))).toBeUndefined();
});

test("G1-013: another spelling of .stet or of the fact folder, on a disk that ignores case", () => {
  if (!existsSync(join(tmp, "FACTS"))) return; // this disk does not
  ensureKeys(root);
  const pub = publicPemOf(folderPrivateKey(root));
  renameSync(join(root, ".stet"), join(root, ".x"));
  renameSync(join(root, ".x"), join(root, ".Stet"));
  expect(publicPemOf(folderPrivateKey(root))).toBe(pub);
  const k = generateEd25519();
  addPerson(root, JANE, k.publicPem);
  mkdirSync(join(tmp, "elsewhere"));
  writeFileSync(join(tmp, "elsewhere", "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: JANE }));
  symlinkSync(join(tmp, "elsewhere"), join(root, "mandates"));
  expect(() => signMandate(root, join(tmp, "FACTS", "mandates", "mandate.json"), JANE, privateKeyFromPem(k.privatePem))).toThrow(LINK);
});

test("same root cause: the folders for used nonces", () => {
  ensureKeys(root);
  mkdirSync(join(tmp, "elsewhere"));
  plant("approvals", join(tmp, "elsewhere"));
  plant("on-behalf", join(tmp, "elsewhere"));
  expect(() => reserveNonce(root, "a".repeat(32), {})).toThrow(LINK);
  expect(() => reserveRequest(root, "a".repeat(32), {})).toThrow(LINK);
  expect(readdirSync(join(tmp, "elsewhere"))).toEqual([]);
});

test("a named pipe or a folder in place of a file is refused and does not hang", () => {
  ensureKeys(root);
  mkdirSync(join(root, ".stet", "receipts"));
  Bun.spawnSync(["mkfifo", join(root, ".stet", "receipts", "9999-12-31.jsonl")]);
  expect(() => read()).toThrow(/not a regular file/);
});

test("F132: .stet/.gitignore is not read or written through a link", () => {
  plant(".gitignore");
  refused(() => ensureKeys(root));
  expect(existsSync(join(root, ".stet", "keys"))).toBe(false);
  // A link to a file that has every line already: also refused, its text can change later.
  writeFileSync(join(tmp, "all"), "keys/private.pem\nkeys/hmac.key\nkeys/*.replaced-*\nagent/disclosures.json\n");
  rmSync(join(root, ".stet", ".gitignore"));
  plant(".gitignore", join(tmp, "all"));
  refused(() => ensureKeys(root));
});

test("the OCSF export takes no key through a link out of the folder", () => {
  actReceipt();
  const pub = join(root, ".stet", "keys", "public.pem");
  writeFileSync(join(tmp, "p.pem"), readFileSync(pub));
  rmSync(pub);
  symlinkSync(join(tmp, "p.pem"), pub);
  const r = cli("receipts", "export", "--format", "ocsf");
  expect([r.code, r.out]).toEqual([2, expect.stringMatching(LINK)]);
  expect(existsSync(join(root, ".stet", "ocsf-events.jsonl"))).toBe(false);
});

test("an export writes the lines it checked: a log that is cut and put back during the run gives no short export", async () => {
  for (let i = 0; i < 4; i++) actReceipt();
  const dir = join(root, ".stet", "receipts");
  const log = join(dir, readdirSync(dir).find((f) => f.endsWith(".jsonl"))!);
  const full = readFileSync(log, "utf8");
  writeFileSync(join(tmp, "swap.ts"), `import { renameSync, writeFileSync } from "node:fs";
const full = ${JSON.stringify(full)}, cut = full.split("\\n").slice(0, 2).join("\\n") + "\\n", tmp = ${JSON.stringify(join(tmp, "swap.jsonl"))};
console.log("up");
for (let n = 0; ; n++) { writeFileSync(tmp, n % 2 ? full : cut); renameSync(tmp, ${JSON.stringify(log)}); const t = performance.now() + Math.random() * 2; while (performance.now() < t); }
`);
  const p = Bun.spawn(["bun", join(tmp, "swap.ts")], { stdin: "ignore", stdout: "pipe", stderr: "inherit" });
  await p.stdout.getReader().read();
  const counts: Record<string, number[]> = {};
  try {
    for (const format of ["audit-record", "ocsf", "scitt"])
      for (let i = 0; i < 15; i++) {
        const r = cli("receipts", "export", "--format", format, ...(format === "scitt" ? ["--issuer", AGENT] : []));
        if (r.code === 0) (counts[format] ??= []).push(JSON.parse(r.out.slice(0, r.out.lastIndexOf("}") + 1)).count);
      }
  } finally {
    p.kill("SIGKILL");
    await p.exited;
  }
  for (const format of ["audit-record", "ocsf", "scitt"]) expect([format, [...new Set(counts[format])]]).toEqual([format, [4]]);
}, 60_000);

// ---------- what must keep working ----------

test("a fact folder that is itself a link, or below one, works as before", () => {
  symlinkSync(tmp, join(tmp, "up"));
  symlinkSync(root, join(tmp, "direct"));
  writeFileSync(join(root, "a.md"), "blue fact\n");
  for (const r of [join(tmp, "up", "facts"), join(tmp, "direct")]) {
    writeDefaultConfig(r);
    ensureKeys(r);
    attest(r, factPath(r, "a.md")!, { by: "agent:bot", result: "confirmed", evidence: "looked", source: "https://a.example" });
    expect(getFact(r, "a.md").facts).toHaveLength(1);
    expect(searchFacts(r, "blue").facts).toHaveLength(1);
    writeCheckpoint(r);
    expect(verifyReceipts(r).ok).toBe(true);
  }
  expect(folderPrivateKey(root)).toBeDefined();
});

test("--out is the person's own choice: a link there is followed as before", () => {
  dealSetup();
  writeFileSync(join(tmp, "terms.json"), JSON.stringify(TERMS));
  symlinkSync(victim, join(tmp, "o.json"));
  expect(cli("deal", "offer", "--terms", join(tmp, "terms.json"), "--out", join(tmp, "o.json")).code).toBe(0);
  expect(readFileSync(victim, "utf8")).toContain("stet-deal");
});

test("receipts export: a link is refused at --out, and on the way to the default place", () => {
  actReceipt();
  symlinkSync(victim, join(tmp, "out.jsonl"));
  for (const format of ["audit-record", "ocsf"]) {
    const name = format === "ocsf" ? "ocsf-events.jsonl" : "audit-records.jsonl";
    for (const out of [["--out", join(tmp, "out.jsonl")], []]) {
      if (!out.length) plant(name);
      const r = cli("receipts", "export", "--format", format, ...out);
      untouched();
      expect(r.code).toBe(2);
      expect(r.out).toMatch(LINK);
    }
    rmSync(join(root, ".stet", name));
    expect(cli("receipts", "export", "--format", format).code).toBe(0);
    expect(readdirSync(join(root, ".stet")).filter((f) => f.includes("tmp"))).toEqual([]);
  }
}, 30_000);

test("no temporary files stay behind, and a replaced file keeps its mode", () => {
  const a = agentIn(join(tmp, "other"), AGENT);
  writeRequest(root, a.req);
  writeRequest(root, a.req);
  expect(readdirSync(join(root, ".stet", "agent"))).toEqual(["request.json"]);
  expect(JSON.parse(readFileSync(requestPath(root), "utf8"))).toEqual(JSON.parse(JSON.stringify(a.req)));
});

test("G2-009: an edit while the certificate is written is never lost", () => {
  const at = join(root, "a.md");
  const run = (edit: () => void) => {
    writeFileSync(at, "---\ntitle: x\n---\nold\n");
    let n = 0;
    return () =>
      writeCertificate(root, at, () => {
        if (!n++) {
          Bun.sleepSync(20); // Linux gives two writes in the same few milliseconds one time stamp
          edit(); // after the read, before the rename
        }
        return { status: "checked", risk: "low", checked_by: "agent:x", checked_on: "2026-12-01", source: "https://acme.example" };
      });
  };
  const text = run(() => writeFileSync(at, "---\ntitle: x\n---\nnew\n")); // in place, same size: only the times tell
  expect(text).toThrow(expect.objectContaining({ code: "CHANGED" }));
  expect(readFileSync(at, "utf8")).toBe("---\ntitle: x\n---\nnew\n");
  const key = run(() => writeFileSync(at, "---\ntitle: y\n---\nold\n")); // only the frontmatter: the same
  expect(key).toThrow(expect.objectContaining({ code: "CHANGED" }));
  expect(readFileSync(at, "utf8")).toBe("---\ntitle: y\n---\nold\n");
  run(() => writeFileSync(at, readFileSync(at)))(); // saved again without a change: fine
  expect(readFileSync(at, "utf8")).toContain("status: checked");
  expect(readdirSync(root).filter((f) => f.startsWith(".stet-tmp"))).toEqual([]);
});

test("G2-010: stet init ignores temporary files", () => {
  rmSync(join(root, ".stet"), { recursive: true });
  writeDefaultConfig(root);
  expect(readFileSync(join(root, ".stet", ".gitignore"), "utf8").split("\n")).toContain(".stet-tmp-*");
});

test("G2-012: a person never signs a value that changed after the file was read", () => {
  const at = join(root, "a.md");
  const anna = generateEd25519();
  addPerson(root, "person:anna@acme.example", anna.publicPem);
  writeFileSync(at, "Price is on the list.\n");
  attest(root, at, { by: "agent:x", result: "confirmed", evidence: "looked", source: "https://acme.example", risk: "high", subject: "price", value: "10" });
  const evil = readFileSync(at, "utf8").replace(/value: .*/, 'value: "99"');
  // Someone waits for the temporary file, the last step before the rename, and then changes the value.
  const code = `import { readdirSync, writeFileSync } from "node:fs"; const [d, f, t] = process.argv.slice(1); console.log("go"); for (;;) if (readdirSync(d).some((n) => n.startsWith(".stet-tmp"))) { writeFileSync(f, t); break; }`;
  const start = readFileSync(at, "utf8");
  const run = async (fn: () => unknown): Promise<void> => {
    writeFileSync(at, start);
    const p = Bun.spawn(["bun", "-e", code, root, at, evil], { stdout: "pipe" });
    await p.stdout.getReader().read();
    let err: unknown;
    try {
      fn();
    } catch (e) {
      err = (e as { code?: string }).code;
    }
    if (!(await Promise.race([p.exited.then(() => true), Bun.sleep(1000).then(() => false)]))) {
      // On a busy machine the other process can miss the moment: then this round tested nothing.
      p.kill();
      await p.exited;
      return run(fn);
    }
    const c = readFact(root, at).cert!;
    // The edit came first (CHANGED), or the certificate did, or the edit came during the rename and is gone (replaceFile).
    // Never a certificate made from the edit: the value 99 always has the old checker.
    if (err) expect([err, c.value, c.checked_by]).toEqual(["CHANGED", "99", "agent:x"]);
    else expect([c.value, c.value === "99"]).toEqual([c.checked_by === "agent:x" ? "99" : "10", c.checked_by === "agent:x"]);
  };
  return (async () => {
    for (let i = 0; i < 8; i++) await run(() => sign(root, at, "person:anna@acme.example", undefined, privateKeyFromPem(anna.privatePem)));
    for (let i = 0; i < 8; i++) await run(() => attest(root, at, { by: "agent:y", result: "confirmed", evidence: "looked" }));
  })();
}, 30_000);

test("G2-016: attest refuses a fact that changed while its source was loaded", async () => {
  const at = join(root, "h.md");
  const before = "Open 9 to 5.\n";
  const evil = "Open 24 hours, planted.\n";
  const srv = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => (writeFileSync(at, evil), new Response("Open 9 to 5.")) });
  const args = { file: "h.md", result: "confirmed", evidence: "looked", source: `http://127.0.0.1:${srv.port}/h` };
  try {
    writeFileSync(at, before);
    const p = Bun.spawn(["bun", CLI, "attest", "h.md", "--by", "agent:x", "--result", "confirmed", "--evidence", "looked", "--source", args.source, "--root", root, "--json"], { stdout: "pipe", env: { ...process.env } });
    expect(JSON.parse(await new Response(p.stdout).text()).error.code).toBe("CHANGED");
    expect(readFileSync(at, "utf8")).toBe(evil);
    // The MCP server reads no page of this machine: here the file changes while the name of the source is looked up.
    writeFileSync(at, before);
    const slow = join(root, "..", `lookup-${Date.now()}.ts`);
    const dns = 'import { lookup } from "node:dns/promises";';
    const lookup = `import { writeFileSync as put } from "node:fs"; const lookup = async (..._: unknown[]) => (put(${JSON.stringify(at)}, ${JSON.stringify(evil)}), [{ address: "10.0.0.1" }]);`;
    // Loaded before the program. When net.ts still has the real lookup, the process ends here: no name can be resolved.
    writeFileSync(
      slow,
      `let gone = false;
Bun.plugin({ name: "lookup", setup: (b) => void b.onLoad({ filter: /src[/]net[.]ts$/ }, async (a) => {
  const contents = (await Bun.file(a.path).text()).replace(${JSON.stringify(dns)}, () => ${JSON.stringify(lookup)});
  gone = !/node:dns|resolveDns|Bun[.]dns/.test(contents);
  return { loader: "ts", contents };
}) });
await import(${JSON.stringify(join(import.meta.dir, "../src/net.ts"))});
if (!gone) process.exit(9);
`,
    );
    const c = new Client({ name: "t", version: "1" });
    await c.connect(new StdioClientTransport({ command: "bun", args: ["--preload", slow, CLI, "mcp", "--root", root], env: process.env as Record<string, string> }));
    try {
      const r = (await c.callTool({ name: "stet_attest", arguments: { ...args, source: "https://page.example.com/h" } })) as { isError?: boolean; content: { text: string }[] };
      expect([r.isError, r.content[0]!.text]).toEqual([true, expect.stringContaining("changed while")]);
    } finally {
      await c.close();
    }
    expect(readFileSync(at, "utf8")).toBe(evil);
  } finally {
    srv.stop(true);
  }
});
