// G7-016: a certificate that every verifier calls bad_format is not signed into the log (AGENT-CERT.md, Registry).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { statePaths } from "../src/issuer";
import { sealWith } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { buildRegistry, verifyRegistry } from "../src/registry";
import { issueIntoState, renewIntoState, type AgentRequest } from "./helpers/agentcert";
import { at, json, PASS, world, type World } from "./helpers/registry-world";

let tmp: string;
let w: World;
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-shape-")));
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  w = world(tmp);
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

type Op = ReturnType<World["op"]>;
/** A request that somebody changed by hand and signed again with the folder key. */
const byHand = (o: Op, agent: object): AgentRequest => {
  const { sig: _s, ...body } = o.req() as AgentRequest & { sig: unknown };
  return sealWith(folderPrivateKey(o.root), { ...body, agent: { ...body.agent, ...agent } }) as AgentRequest;
};
const files = () => [readdirSync(statePaths(w.state).certs).sort(), readFileSync(statePaths(w.state).log, "utf8"), readFileSync(statePaths(w.state).revoked, "utf8")];
const BAD: [object, string][] = [
  [{ gateway_key: "no key" }, "agent.gateway_key is not a valid public key PEM"],
  [{ gateway_key: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" }, "agent.gateway_key is not a valid public key PEM"],
  [{ colour: "red" }, "unknown field agent.colour"],
];

test("G7-016: issue and renew refuse a request that would give a bad_format certificate, name the field and write nothing", () => {
  const a = w.op("a");
  const cert = w.issue(a);
  const b = w.op("b");
  const before = files();
  let shown = 0;
  const o = { level: "verified" as const, checks: PASS, priv: w.iss.priv, issued: at(-0.1), days: 90, hide: ["mandate.summary.actions"], onDisclosures: () => void shown++ };
  for (const [agent, why] of BAD) {
    expect(() => issueIntoState(w.state, byHand(b, agent), o)).toThrow(why);
    expect(() => renewIntoState(w.state, cert.serial, byHand(a, agent), { ...o, reason: "scheduled" })).toThrow(why);
  }
  expect([files(), shown]).toEqual([before, 0]);
  // The same requests without the bad field, with the same options.
  expect(renewIntoState(w.state, cert.serial, byHand(a, {}), { ...o, reason: "scheduled" }).cert.level).toBe("verified");
  expect([issueIntoState(w.state, byHand(b, {}), o).level, shown]).toEqual(["verified", 2]);
});

test("G7-016: the way out for a state that has such a certificate: revoke it, take its file away, and its serial is not used again", async () => {
  for (const n of ["last", "middle"]) {
    const v = world(tmp, n);
    v.issue(v.op("a"));
    const odd = v.issue(v.op("b"));
    if (n === "middle") v.issue(v.op("c"));
    const file = join(statePaths(v.state).certs, `${odd.serial}.json`);
    v.revoke(odd.serial);
    renameSync(file, join(v.base, "away.json"));
    const next = v.issue(v.op("d"), v.iss, at(-0.1));
    // The numbers start again each year: around the new year the two certificates can have different years.
    const year = next.serial.slice(0, 9);
    expect(next.serial).toBe(`${year}${!odd.serial.startsWith(year) ? "000001" : n === "middle" ? "000004" : "000003"}`);
    v.refresh();
    const { skipped } = buildRegistry(v.state, v.reg, { url: "https://stet.vantar.xyz" });
    expect(skipped.map((s) => s.serial)).toEqual([odd.serial]);
    const r = await verifyRegistry(v.reg, { roots: [v.root.pem], leftOut: [odd.serial] });
    expect([r.ok, r.problems, json(join(v.reg, "v1/revoked.json")).entries.map((e: { serial: string }) => e.serial)]).toEqual([true, [], [odd.serial]]);
  }
});
