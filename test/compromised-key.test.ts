// RC-003: a receipt or gateway key that this issuer revoked for key_compromise gets no new certificate (AGENT-CERT.md, Revocation).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { cpSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { logHeadOf, readLogLines, signRevocations, statePaths } from "../src/issuer";
import { buildRegistry, verifyRegistry } from "../src/registry";
import { buildRequest, renewIntoState } from "./helpers/agentcert";
import { at, keyPair, PASS, world, type World } from "./helpers/registry-world";

let tmp: string;
let w: World;
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-rc3-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  w = world(tmp);
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

type Op = ReturnType<World["op"]>;
/** Another agent id with the folder key of `o`, and with a gateway key when one is given. */
const other = (o: Op, n: string, gatewayPub?: string): Op => {
  const mandate = join(o.root, `${n}.json`);
  const id = `agent:${n}.example/bot`;
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: id, actions: ["answer"], signed_by: `person:j@${n}.example` }));
  return { ...o, id, domain: `${n}.example`, mandate, req: () => buildRequest(o.root, { id, operator: n, domain: `${n}.example`, mandateFile: mandate, ...(gatewayPub ? { gatewayKey: gatewayPub } : {}) }) };
};
const renew = (serial: string, o: Op) => renewIntoState(w.state, serial, o.req(), { reason: "scheduled", level: "verified", checks: PASS, priv: w.iss.priv, issued: at(-0.01), days: 90 } as Parameters<typeof renewIntoState>[3]);
const stateFiles = () => readdirSync(statePaths(w.state).certs).length;

test("RC-003: issue and renew refuse a receipt key that was revoked for key_compromise, for every agent id", () => {
  const a = w.op("a");
  const cert = w.issue(a);
  const twin = w.issue(other(a, "twin")); // the same key, issued before anybody knew
  w.revoke(cert.serial);
  const n = stateFiles();
  const why = new RegExp(`receipt key of this request .* is in ${cert.serial}, which was revoked for key_compromise.*makes a new key .*new request \\(stet agent init\\)`);
  expect(() => w.issue(a, w.iss, at(-0.1))).toThrow(why);
  expect(() => w.issue(other(a, "b"), w.iss, at(-0.1))).toThrow(why);
  expect(() => renew(cert.serial, a)).toThrow(why); // not "issue a new certificate"
  expect(() => renew(twin.serial, other(a, "twin"))).toThrow(why);
  expect(stateFiles()).toBe(n);
  // A new key is the way out.
  rmSync(join(a.root, ".stet", "keys"), { recursive: true });
  const fresh = w.op("a2");
  cpSync(join(fresh.root, ".stet", "keys"), join(a.root, ".stet", "keys"), { recursive: true });
  expect(w.issue(a, w.iss, at(-0.1)).agent.id).toBe(a.id);
});

test("RC-003: the same for the gateway key, also as the receipt key of another folder", () => {
  const pub = keyPair().pem;
  const cert = w.issue(other(w.op("a"), "a", pub));
  w.revoke(cert.serial);
  expect(() => w.issue(other(w.op("b"), "b", pub), w.iss, at(-0.1))).toThrow(/gateway key of this request .*stet gateway keygen/);
  expect(w.issue(w.op("c"), w.iss, at(-0.1)).level).toBe("verified");
});

test("RC-003: another reason to revoke says nothing against the key", () => {
  const a = w.op("a");
  const cert = w.issue(a);
  w.revoke(cert.serial, at(-1), "non_payment");
  expect(() => renew(cert.serial, a)).toThrow("is revoked: issue a new certificate");
  expect(w.issue(a, w.iss, at(-0.1)).agent.id).toBe(a.id);
});

test("RC-003: registry verify names a certificate with a compromised key; one from before the revocation does not stop the job", async () => {
  const a = w.op("a");
  const cert = w.issue(a);
  const twin = w.issue(other(a, "twin"));
  w.revoke(cert.serial);
  w.refresh();
  w.build();
  const check = () => verifyRegistry(w.reg, { roots: [w.root.pem] });
  const old = await check();
  expect([old.ok, old.problems]).toEqual([true, []]);
  expect(old.warnings).toEqual([expect.stringMatching(new RegExp(`^${twin.serial}: compromised_key: its receipt key is in ${cert.serial}, .*revoke ${twin.serial} too`))]);
  // One that was issued after the revocation: made with another reason, then the list is signed with this one.
  const v = world(tmp, "v", w.root);
  const x = v.op("x");
  const first = v.issue(x);
  v.revoke(first.serial, at(-1), "non_payment");
  const second = v.issue(x, v.iss, at(-0.1));
  v.refresh();
  v.build();
  writeFileSync(statePaths(v.state).revoked, JSON.stringify(signRevocations(v.iss.priv, "iss-1", [{ serial: first.serial, reason: "key_compromise", revoked_at: at(-1) }], at(0), 168, logHeadOf(readLogLines(v.state)))));
  buildRegistry(v.state, v.reg, { url: "https://stet.vantar.xyz" });
  const bad = await verifyRegistry(v.reg, { roots: [w.root.pem] });
  expect([bad.ok, bad.problems]).toEqual([false, [expect.stringContaining(`${second.serial}: compromised_key: `)]]);
  // Revoked too: the state is right again.
  v.revoke(second.serial, at(-0.05));
  v.refresh();
  v.build();
  expect((await verifyRegistry(v.reg, { roots: [w.root.pem] })).ok).toBe(true);
});
