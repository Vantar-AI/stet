// The registry as it is built and checked: a certificate of a revoked key is shown as revoked, one bad certificate does
// not stop the build (F34), and the agent id index is checked against the certificates (F95).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRegistry, verifyRegistry } from "../src/registry";
import { appendLog } from "../src/issuer";
import { sealWith, sha } from "../src/keys";
import { at, json, world, type World } from "./helpers/registry-world";

let tmp: string;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-rb-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS"]) delete process.env[k];
});
afterEach(() => {
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const verify = (w: World, dir = w.reg) => verifyRegistry(dir, { roots: w.roots.roots });
const read = (w: World, rel: string) => readFileSync(join(w.reg, rel), "utf8");

test("a certificate of a revoked key is revoked on the page, the badge and in the JSON, and the agent id leaves it", async () => {
  const w = world(tmp);
  const [a, b] = [w.op("a"), w.op("b")];
  const byAuditor = w.issue(a, w.aud);
  const other = w.issue(b);
  w.stopKey("aud-1");
  w.refresh();
  w.build();
  expect(json(join(w.reg, `v1/agents/${byAuditor.serial}.json`)).status).toBe("revoked");
  expect(read(w, `badge/${byAuditor.serial}.svg`)).toContain("revoked");
  for (const p of [`a/${byAuditor.serial}/index.html`, "a/a.example/bot/index.html"]) expect(read(w, p)).toContain("Not valid: revoked");
  expect(json(join(w.reg, `v1/agents/${other.serial}.json`)).status).toBe("active");
  expect(json(join(w.reg, "v1/index.json")).agents[a.id]).toBe(byAuditor.serial); // the newest one while all are revoked
  expect((await verify(w)).problems).toEqual([]);
  const again = w.issue(a);
  w.refresh();
  w.build();
  expect(json(join(w.reg, "v1/index.json")).agents[a.id]).toBe(again.serial);
  expect((await verify(w)).problems).toEqual([]);
  // A page that still calls it active is a problem.
  const f = join(w.reg, `v1/agents/${byAuditor.serial}.json`);
  writeFileSync(f, JSON.stringify({ ...json(f), status: "active" }));
  expect((await verify(w)).problems.join()).toContain("status says active, should be revoked");
});

/** Put another document into the issuer state, as an older issuer could have signed it. */
const spoil = (w: World, serial: string, change: (c: any) => void) => {
  const f = join(w.state, "certs", `${serial}.json`);
  const c = json(f);
  change(c);
  writeFileSync(f, JSON.stringify(c));
};

test("F34: hidden actions, or a summary without them, do not stop the build", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"), undefined, undefined, { hide: ["mandate.summary.actions"], onDisclosures: () => {} });
  const d = w.issue(w.op("b"));
  spoil(w, d.serial, (x) => (x.mandate.summary = {}));
  w.refresh();
  const r = buildRegistry(w.state, w.reg, { url: "https://r.test" });
  expect([r.skipped, r.agents]).toEqual([[], 2]);
  for (const s of [c.serial, d.serial]) expect(read(w, `a/${s}/index.html`)).toContain("not shown by the operator");
});

test("F34: a certificate that cannot be shown is named and left out, the rest is built, exit 1", async () => {
  const w = world(tmp);
  const [a, b, d] = [w.op("a"), w.op("b"), w.op("d")];
  const [ca, cb, cd] = [w.issue(a), w.issue(b), w.issue(d)];
  w.revoke(cd.serial);
  w.refresh();
  w.build();
  expect(existsSync(join(w.reg, `v1/agents/${ca.serial}.json`))).toBe(true);
  spoil(w, ca.serial, (x) => (x.mandate.summary.limits = [null]));
  const run = () => {
    const p = Bun.spawnSync(["bun", CLI, "issuer", "registry", "build", "--state", w.state, "--out", w.reg, "--url", "https://r.test", "--json"], { env: { ...process.env } as Record<string, string> });
    return { code: p.exitCode, out: JSON.parse(p.stdout.toString()) };
  };
  const r = run();
  expect(r.code).toBe(1);
  expect(r.out).toMatchObject({ ok: false, agents: 2, skipped: [{ serial: ca.serial }] });
  for (const p of [`v1/agents/${ca.serial}.json`, `a/${ca.serial}/index.html`, `badge/${ca.serial}.svg`, "a/a.example/bot/index.html"]) expect([p, existsSync(join(w.reg, p))]).toEqual([p, false]); // nor what an earlier build wrote
  expect(json(join(w.reg, "v1/revoked.json")).entries.map((e: any) => e.serial)).toEqual([cd.serial]);
  // The index keeps the line of the agent (since 0.29): its own domain must not speak for it while its certificate is left out.
  expect(json(join(w.reg, "v1/index.json")).agents).toEqual({ [a.id]: ca.serial, [b.id]: cb.serial, [d.id]: cd.serial });
  expect(json(join(w.reg, `v1/agents/${cb.serial}.json`)).status).toBe("active");
  expect((await verify(w)).problems.join()).toContain(`${ca.serial} is in the log but not in the index`);
  const said = await verifyRegistry(w.reg, { roots: w.roots.roots, leftOut: [ca.serial] });
  expect([said.problems, said.warnings.join().includes(ca.serial)]).toEqual([[], true]);
  // The status job (ops/stet-status-refresh.sh) goes on with the serials that the build named.
  writeFileSync(join(w.base, "root.pem"), w.root.pem);
  const check = (...more: string[]) => ((p) => (p.exitCode === 0 ? 0 : p.stderr.toString() + p.stdout.toString()))(Bun.spawnSync(["bun", CLI, "issuer", "registry", "verify", w.reg, ...more], { env: { ...process.env, STET_TRUST_ROOTS: join(w.base, "root.pem") } as Record<string, string> }));
  expect([check() === 0, check("--left-out", ca.serial)]).toEqual([false, 0]);
  const src = readFileSync(join(import.meta.dir, "..", "ops", "stet-status-refresh.sh"), "utf8");
  const part = src.slice(src.indexOf("MAX_LEFT_OUT="), src.indexOf('DONE=""')) + src.slice(src.indexOf("  BUILT="), src.indexOf('  echo "/  https'));
  expect(part).toContain("--left-out");
  const job = () => {
    const f = w.file(`set -euo pipefail\nlog() { echo "$*"; }\ncd "${w.base}"\nrm -rf dist head.json\nstet() { bun "${CLI}" "$@"; }\nSTET_CLI=stet\nSAID="${w.base}/said"\nHEAD_FILE=\"${w.base}/head.json\"\n${part}\necho PUBLISH\n`, "job.sh");
    const p = Bun.spawnSync(["bash", f], { env: { ...process.env, STET_TRUST_ROOTS: join(w.base, "root.pem") } as Record<string, string> });
    return { code: p.exitCode, out: p.stdout.toString() };
  };
  expect(job()).toMatchObject({ code: 0, out: expect.stringMatching(new RegExp(`WARN: left out.*${ca.serial}\nPUBLISH`)) });
  const list = readFileSync(join(w.state, "revoked.json"), "utf8");
  writeFileSync(join(w.state, "revoked.json"), "{ cut");
  const stopped = job();
  expect([stopped.code === 0, stopped.out.includes("PUBLISH")]).toEqual([false, false]);
  writeFileSync(join(w.state, "revoked.json"), list);
  // The same for a file that is no JSON at all.
  writeFileSync(join(w.state, "certs", `${ca.serial}.json`), "{ cut");
  expect(run().out.skipped).toEqual([{ serial: ca.serial, why: expect.stringContaining("not JSON") }]);
}, 30_000);

test("F34: a build that fails writes nothing", () => {
  const w = world(tmp);
  w.issue(w.op("a"));
  w.refresh();
  writeFileSync(join(w.state, "revoked.json"), "{ cut");
  expect(() => buildRegistry(w.state, w.reg)).toThrow();
  expect(existsSync(w.reg) ? readdirSync(w.reg) : []).toEqual([]);
});

test("a log line that two readers can read in two ways stops the build: the index would miss what the line ends (review R2-005)", () => {
  const w = world(tmp);
  w.issue(w.op("a"));
  w.refresh();
  w.build();
  const before = read(w, "v1/index.json");
  const log = w.log();
  writeFileSync(join(w.state, "log.jsonl"), [...log.slice(0, -1), log.at(-1)!.replace('{"v":1', '{"v":7,"v":1')].join("\n") + "\n");
  expect(() => w.build()).toThrow("Nothing was built");
  expect(read(w, "v1/index.json")).toBe(before);
  // A crash cut the last line: the build goes on, so that a list with a new revocation still gets out.
  writeFileSync(join(w.state, "log.jsonl"), [...log, log.at(-1)!.slice(0, 40)].join("\n") + "\n");
  expect(() => w.build()).not.toThrow();
});

test("F95: an agent id that points to another or an older certificate is a problem", async () => {
  const w = world(tmp);
  const [a, b] = [w.op("a"), w.op("b")];
  const old = w.issue(a);
  const cb = w.issue(b);
  const now = w.issue(a);
  w.refresh();
  w.build();
  const f = join(w.reg, "v1/index.json");
  const good = json(f);
  expect((await verify(w)).problems).toEqual([]);
  for (const [agents, says] of [
    [{ ...good.agents, [a.id]: cb.serial }, `index: ${a.id} points to ${cb.serial}, should be ${now.serial}`],
    [{ ...good.agents, [a.id]: old.serial }, `index: ${a.id} points to ${old.serial}, should be ${now.serial}`],
    [{ [b.id]: cb.serial }, `index: ${a.id} is missing, should point to ${now.serial}`],
    [{ ...good.agents, "agent:evil.example/x": cb.serial }, `index: agent:evil.example/x points to ${cb.serial}, but no certificate is for it`],
  ] as const) {
    writeFileSync(f, JSON.stringify({ ...good, agents }));
    const r = await verify(w);
    expect(r.ok).toBe(false);
    expect(r.problems.join("\n")).toContain(says);
  }
  writeFileSync(f, JSON.stringify({ ...good, domains: { "evil.example": Object.values(good.domains).flat() } }));
  expect((await verify(w)).problems.join()).toContain(`index: ${cb.serial} is listed under evil.example, its operator is b.example`);
});

test("G3-008: the status job publishes for one broken or missing certificate file and fails at the end; for more it publishes nothing", async () => {
  const w = world(tmp);
  const certs = ["a", "b", "c"].map((n) => w.issue(w.op(n)));
  w.revoke(certs[2]!.serial);
  writeFileSync(join(w.base, "root.pem"), w.root.pem);
  const src = readFileSync(join(import.meta.dir, "..", "ops", "stet-status-refresh.sh"), "utf8");
  const part = src.slice(src.indexOf("MAX_LEFT_OUT="), src.indexOf('DONE=""')) + src.slice(src.indexOf("  BUILT="), src.indexOf('  echo "/  https'));
  const end = src.slice(src.indexOf('log "ok: re-signed'));
  const job = (env: Record<string, string> = {}) => {
    const f = w.file(`set -euo pipefail\nlog() { echo "$*"; }\ncd "${w.base}"\nrm -rf dist head.json\nstet() { bun "${CLI}" "$@"; }\nSTET_CLI=stet\nSAID="${w.base}/said"\nHEAD_FILE=\"${w.base}/head.json\"\nNEXT_UPDATE=48h\n${part}\necho PUBLISH\n${end}`, "job.sh");
    const p = Bun.spawnSync(["bash", f], { env: { ...process.env, STET_TRUST_ROOTS: join(w.base, "root.pem"), ...env } as Record<string, string> });
    return [p.exitCode === 0, p.stdout.toString().includes("PUBLISH")];
  };
  const file = (i: number) => join(w.state, "certs", `${certs[i]!.serial}.json`);
  const good = certs.map((_, i) => readFileSync(file(i), "utf8"));
  expect(job()).toEqual([true, true]);
  rmSync(file(0));
  expect(buildRegistry(w.state, w.reg).skipped).toEqual([{ serial: certs[0]!.serial, why: "its file is missing, the log has it" }]);
  expect(job()).toEqual([false, true]);
  expect(job({ STET_MAX_LEFT_OUT: "0" })).toEqual([false, false]);
  writeFileSync(file(1), "{ cut");
  expect(job()).toEqual([false, false]);
  expect(job({ STET_MAX_LEFT_OUT: "2" })).toEqual([false, true]);
  writeFileSync(file(2), "{ cut");
  expect(job()).toEqual([false, false]);
  good.forEach((x, i) => writeFileSync(file(i), x));
  // A line with a wrong, later date stops the job until the operator names it.
  const log = w.log();
  const add = (k: typeof w.root, key_id: string, e: object) => writeFileSync(join(w.state, "log.jsonl"), [...log, JSON.stringify(sealWith(k.priv, { v: 1, seq: log.length, ts: at(30), ...e, key_id, prev: sha(log.at(-1)!) }))].join("\n") + "\n");
  add(w.iss, "iss-1", { event: "issue", serial: certs[0]!.serial, cert_sha256: "0".repeat(64) });
  expect(job()).toEqual([false, false]);
  expect(job({ STET_FUTURE_LINES: String(log.length) })).toEqual([true, true]);
  // A line of the root is put right by the next one, never let through.
  add(w.root, "root", { event: "tester", key_ref: "x.example", reason: "removed" });
  expect(job({ STET_FUTURE_LINES: String(log.length) })).toEqual([false, false]);
  add(w.iss, "iss-1", { event: "issue", serial: certs[0]!.serial, cert_sha256: "0".repeat(64), ts: at(-0.1) });
  // Only a plain number is a limit.
  writeFileSync(file(0), "{ cut");
  writeFileSync(file(1), "{ cut");
  for (const [v, goes] of [["2", true], ["08", true], ["0002", true], ["1", false], ["", false], ["all", false], ["10%", false], [" 5", false], ["-1", false], ["1||9", false], ["1.5", false], ["99999999999999999999", false], ["a[$(touch x)]", false]] as const) expect([v, job({ STET_MAX_LEFT_OUT: v })]).toEqual([v, [false, goes]]);
}, 60_000);

test("G3-011: a revocation in the log that the list lacks is a problem; the line of another auditor is not", async () => {
  const w = world(tmp);
  const [ca, cb] = [w.issue(w.op("a")), w.issue(w.op("b"))];
  w.refresh();
  const list = readFileSync(join(w.state, "revoked.json"), "utf8");
  appendLog(w.state, w.aud.priv, "aud-1", { event: "revoke", serial: cb.serial, reason: "misstatement" }, at(-0.2));
  w.build();
  expect((await verify(w)).problems).toEqual([]);
  w.revoke(ca.serial);
  writeFileSync(join(w.state, "revoked.json"), list);
  w.build();
  expect((await verify(w)).problems).toEqual([expect.stringMatching(new RegExp(`^${ca.serial}: the log revokes it .*the revocation list does not`))]);
  // Also when the certificate itself is left out.
  rmSync(join(w.state, "certs", `${ca.serial}.json`));
  w.build();
  expect((await verifyRegistry(w.reg, { roots: w.roots.roots, leftOut: [ca.serial] })).problems.join()).toContain(`${ca.serial}: the log revokes it`);
});
