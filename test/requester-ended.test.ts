// F88: a requester's certificate given to stet agent verify --for-cert ends when it is renewed or revoked.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { renewIntoState, selfDeclare } from "./helpers/agentcert";
import { verifyTarget } from "../src/agentverify";
import { sealWith } from "../src/keys";
import { readReceipts } from "../src/receipts";
import { PATHS } from "../src/registry";
import { at, PASS, world, type World } from "./helpers/registry-world";

let tmp: string;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-re-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_MANDATE", "STET_CERT"]) delete process.env[k];
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});

/** One call of `helper` for `peer`, now, checked with the certificates `certs` of the peer. */
async function check(w: World, me: ReturnType<World["op"]>, certs: object[], o: { log?: boolean } = {}) {
  w.refresh();
  w.build();
  const file = w.file(selfDeclare(me.root, me.req()), "me.json");
  const receipts = w.file(readReceipts(me.root).map((x) => x.line).join("\n") + "\n", "receipts.jsonl");
  const p = (x: string) => join(w.reg, x);
  const r = await verifyTarget(file, { roots: w.roots, offline: true, receiptsFile: receipts, forCerts: certs.map((c, i) => w.file(c, `for-${i}.json`)), issuerFile: p(PATHS.issuer), revokedFile: p(PATHS.revoked), ...(o.log === false ? {} : { logFile: p(PATHS.log) }) });
  const rec = r.results[0]!.receipts!;
  return { problems: rec.problems.map((x) => x.problem), text: rec.problems.map((x) => x.detail).join("\n"), warnings: [...r.results[0]!.warnings, ...(rec.warnings ?? [])].join("\n") };
}
const start = () => {
  const w = world(tmp);
  const me = w.op("helper", ["answer", "pay"], { on_behalf: "both" });
  const peer = w.op("peer", ["answer", "pay"]);
  const call = () => void recordAction(me.root, { agent: me.id, action: "pay", argsSha256: "a".repeat(64), outcome: "ok", decision: "allow", onBehalfOf: peer.id });
  const renew = (serial: string, actions: string[], ts: string) => {
    writeFileSync(peer.mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: peer.id, actions, signed_by: `person:j@${peer.domain}` }));
    return renewIntoState(w.state, serial, peer.req(), { level: "verified", checks: PASS, priv: w.iss.priv, registry: "https://r.test", issued: ts, days: 90, reason: "scheduled" }).cert;
  };
  return { w, me, peer, call, renew };
};

test("a call after the renewal needs the new certificate; its narrower mandate then decides", async () => {
  const { w, me, peer, call, renew } = start();
  const old = w.issue(peer);
  call();
  expect((await check(w, me, [old])).problems).toEqual([]);
  const now = renew(old.serial, ["answer"], at(-1));
  const one = await check(w, me, [old]);
  expect(one.problems).toEqual(["requester_not_allowed"]);
  expect(one.text).toContain(`was renewed as ${now.serial}`);
  for (const certs of [[old, now], [now, old]]) {
    const two = await check(w, me, certs);
    expect(two.problems).toEqual(["requester_not_allowed"]);
    expect(two.text).toContain("not in the mandate");
  }
});

test("a call before the renewal is judged with the old certificate", async () => {
  const { w, me, peer, call, renew } = start();
  const old = w.issue(peer);
  call();
  const now = renew(old.serial, ["answer"], at(0, 60_000));
  expect((await check(w, me, [old])).problems).toEqual([]);
  expect((await check(w, me, [now, old])).problems).toEqual([]);
  const later = await check(w, me, [now]);
  expect(later.problems).toEqual(["requester_not_allowed"]);
});

test("after a revocation for any reason the mandate allows nothing; without the log the check says so", async () => {
  const { w, me, peer, call } = start();
  const c = w.issue(peer);
  call();
  expect((await check(w, me, [c], { log: false })).warnings).toContain("it is not known if the certificate was renewed");
  w.revoke(c.serial, at(-1), "operator_request");
  const r = await check(w, me, [c]);
  expect(r.problems).toEqual(["requester_not_allowed"]);
  expect(r.text).toContain("was revoked (operator_request)");
});

test("a certificate that the log does not know is not used", async () => {
  const { w, me, peer, call } = start();
  const c = w.issue(peer);
  call();
  const { sig: _s, ...body } = c as typeof c & Record<string, unknown>;
  const other = { ...body, issuer: c.issuer, serial: "sac_2026_000099" };
  const signed = { ...c, ...(sealWith(w.iss.priv, other as never) as object) };
  const r = await check(w, me, [signed]);
  expect(r.problems).toEqual(["requester_not_allowed"]);
  expect(r.warnings).toContain("not used (not_in_log)");
});
