// Kill switch and revocation status hardening (K1 to K7): every unknown state denies.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, cpSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, verifyCert } from "./helpers/agentcert";
import { AUDIT_LIMITS } from "../src/audit";
import { ProxySession, type Gateway } from "../src/gateway";
import { delegate, MAX_NEXT_UPDATE_HOURS, parseNextUpdate, readJson, revokeCert, signRevocations, verifyRevocations, type RevocationList } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { certStatus, MAX_STATUS_MAX_AGE, resumeAgent, statusCachePath, stopAgent, stopPath, stopped } from "../src/killswitch";
import { readReceipts } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.com/bot";
const cli = (args: string[], cwd: string, env: Record<string, string> = {}) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--json"], { cwd, env: { ...(process.env as Record<string, string>), STET_TEST: "1", ...env } });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, err: r.stderr.toString() };
};
const isRoot = process.getuid?.() === 0; // root ignores file modes: the permission cases cannot run

let tmp: string;
const restore: string[] = []; // folders to make readable again before cleanup

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-ksh-"));
  process.env.STET_TEST = "1";
  for (const k of ["STET_TODAY", "STET_MANDATE", "STET_STOP", "STET_REGISTRY", "STET_CERT", "STET_TRUST_ROOTS"]) delete process.env[k];
  writeFileSync(join(tmp, "mandate.json"), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:jane@acme.com" }));
});
afterEach(() => {
  for (const p of restore.splice(0)) {
    try {
      chmodSync(p, 0o755);
    } catch {}
  }
  rmSync(tmp, { recursive: true, force: true });
});

/** An issuer state, a registry folder, and an operator folder whose key the certificate names, all under `base`. */
function registrySetup(base = tmp) {
  mkdirSync(base, { recursive: true });
  const state = join(base, "state");
  const reg = join(base, "registry");
  const op = join(base, "op");
  mkdirSync(op);
  const root = generateEd25519();
  const issuing = generateEd25519();
  const issuingKey = privateKeyFromPem(issuing.privatePem);
  delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(op, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: join(tmp, "mandate.json") });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: issuingKey, registry: "https://registry.test" });
  const build = () => buildRegistry(state, reg, { url: "https://registry.test" });
  build();
  const certFile = join(op, "cert.json");
  writeFileSync(certFile, JSON.stringify(cert));
  const roots = { roots: [root.publicPem], source: "override" as const };
  const revoke = () => {
    revokeCert(state, issuingKey, cert.serial, "key_compromise");
    build();
  };
  /** Replace the served list with one signed by the real issuing key: `updated` and the hours to next_update are free. */
  const serveList = (updated: string, hours: number, dir = reg) => {
    const cur = readJson<RevocationList>(join(state, "revoked.json"))!;
    const list = signRevocations(issuingKey, "t-issuing-1", cur.entries, updated, hours, cur.log_head);
    writeFileSync(join(dir, "v1", "revoked.json"), JSON.stringify(list));
    return list;
  };
  return { state, reg, op, cert, certFile, roots, revoke, serveList, issuingKey };
}

// ---------- K1 ----------

test("K1: a STOP file the checking user cannot reach still stops (stop_unreadable), a clean absence does not", () => {
  expect(stopped(tmp, undefined)).toBeUndefined(); // no .stet at all
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  expect(stopped(tmp, undefined)).toBeUndefined(); // the folder is there and readable, the file is not: not stopped
  // A STOP path that is a directory, or a dangling symlink.
  mkdirSync(stopPath(tmp));
  expect(stopped(tmp, undefined)).toContain("stop_unreadable");
  rmSync(stopPath(tmp), { recursive: true });
  symlinkSync(join(tmp, "nowhere"), stopPath(tmp));
  expect(stopped(tmp, undefined)).toContain("stop_unreadable");
  expect(resumeAgent(tmp).was_stopped).toBe(true);
  expect(stopped(tmp, undefined)).toBeUndefined();
  // .stet/agent is a file: the STOP path cannot be checked.
  const odd = join(tmp, "odd");
  mkdirSync(join(odd, ".stet"), { recursive: true });
  writeFileSync(join(odd, ".stet", "agent"), "x");
  expect(stopped(odd, undefined)).toContain("stop_unreadable");
  if (isRoot) return;
  // The reported case: root stops with umask 077, another user checks. The folder cannot be searched.
  stopAgent(tmp, "incident 42");
  restore.push(join(tmp, ".stet", "agent"));
  chmodSync(join(tmp, ".stet", "agent"), 0o000);
  expect(stopped(tmp, undefined)).toContain("stop_unreadable");
  // The CLI denies too (exit 3, kill_switch).
  const r = cli(["act", "check", "--action", "answer", "--mandate", "mandate.json"], tmp);
  expect(r.code).toBe(3);
  expect(r.json).toMatchObject({ decision: "deny", kill_switch: true });
  chmodSync(join(tmp, ".stet", "agent"), 0o755);
  // The file itself cannot be read: stopped, as before.
  chmodSync(stopPath(tmp), 0o000);
  expect(stopped(tmp, undefined)).toContain("stopped by the operator");
  // The folder can be listed but not searched (r--): still not a clean "does not exist".
  resumeAgent(tmp);
  chmodSync(join(tmp, ".stet", "agent"), 0o400);
  expect(stopped(tmp, undefined)).toContain("stop_unreadable");
});

// ---------- K2 ----------

test("K2: a list whose next_update is more than 31 days after updated, or that is dated in the future, is refused", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  expect(MAX_NEXT_UPDATE_HOURS).toBe(31 * 24);
  expect(parseNextUpdate("31d")).toBe(MAX_NEXT_UPDATE_HOURS); // the issuer's limit is the same constant
  expect(() => parseNextUpdate("32d")).toThrow();
  const now = new Date().toISOString();
  const issuer = readJson(join(s.reg, ".well-known", "stet-issuer.json")) as Parameters<typeof verifyRevocations>[1];
  // Exactly the maximum still verifies.
  expect(verifyRevocations(s.serveList(now, MAX_NEXT_UPDATE_HOURS), issuer, s.roots.roots).ok).toBe(true);
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
  // Ten years: signed by the real key, and refused everywhere.
  rmSync(statusCachePath(s.op), { force: true });
  const far = s.serveList(now, 24 * 3650);
  const v = verifyRevocations(far, issuer, s.roots.roots);
  expect(v.ok).toBe(false);
  expect(v.why).toContain("31 days");
  const st = await certStatus(s.op, s.certFile, o);
  expect(st.ok).toBe(false);
  expect(st.reasons).toContain("bad_revocation_list");
  expect(existsSync(statusCachePath(s.op))).toBe(false); // never stored: it cannot become the high-water mark
  const log = readFileSync(join(s.reg, "v1", "log.jsonl"), "utf8").split("\n").filter(Boolean);
  const read = verifyCert(s.cert, { roots: s.roots.roots, rootsSource: "override", issuer, revoked: far, log });
  expect(read.valid).toBe(false);
  expect(read.reasons).toContain("bad_revocation_list");
  // A list signed "tomorrow": the kill switch denies (status_stale), reading a certificate warns.
  const tomorrow = new Date(Date.now() + 24 * 3600_000).toISOString();
  const future = s.serveList(tomorrow, 24);
  const st2 = await certStatus(s.op, s.certFile, o);
  expect(st2.ok).toBe(false);
  expect(st2.reasons).toContain("status_stale");
  expect(st2.why).toContain("in the future");
  expect(existsSync(statusCachePath(s.op))).toBe(false);
  const read2 = verifyCert(s.cert, { roots: s.roots.roots, rootsSource: "override", issuer, revoked: future, log });
  expect(read2.valid).toBe(true);
  expect(read2.warnings.join(" ")).toContain("status_stale");
  // Inside the clock skew (5 minutes) it passes.
  s.serveList(new Date(Date.now() + 60_000).toISOString(), 24);
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(true);
});

// ---------- K3 ----------

test("K3: a failed or foreign fetch never replaces the status cache, so a rollback is still found", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  const before = join(tmp, "registry-before");
  cpSync(s.reg, before, { recursive: true });
  s.revoke();
  expect((await certStatus(s.op, s.certFile, o)).reasons).toContain("revoked"); // the cache now holds the revocation
  const cachePath = statusCachePath(s.op);
  const seen = readFileSync(cachePath, "utf8");
  // 1. A check against another registry whose issuer is not trusted here: denied, and the cache stays.
  const foreign = registrySetup(join(tmp, "foreign"));
  const bad = await certStatus(s.op, s.certFile, { ...o, registry: foreign.reg });
  expect(bad.ok).toBe(false);
  expect(bad.reasons).toContain("untrusted_issuer");
  expect(readFileSync(cachePath, "utf8")).toBe(seen);
  // 2. Another registry that does verify (its own root) gets its own cache file; status.json keeps the first one.
  const both = { roots: [...s.roots.roots, ...foreign.roots.roots], source: "override" as const };
  const other = await certStatus(s.op, foreign.certFile, { registry: foreign.reg, roots: both, maxAge: 0 });
  expect(other.why).toContain("another receipt key"); // a deny, but that registry's documents verify
  expect(JSON.parse(readFileSync(cachePath, "utf8")).registry).toBe(s.reg);
  // 3. The first registry now serves the snapshot from before the revocation: the cached list and log still count.
  rmSync(s.reg, { recursive: true });
  cpSync(before, s.reg, { recursive: true });
  const rolled = await certStatus(s.op, s.certFile, o);
  expect(rolled.ok).toBe(false);
  expect(rolled.reasons).toContain("revoked");
  // 4. A same-registry fetch that fails verification (an edited list) does not replace the cache either.
  const list = JSON.parse(readFileSync(join(s.reg, "v1", "revoked.json"), "utf8"));
  writeFileSync(join(s.reg, "v1", "revoked.json"), JSON.stringify({ ...list, updated: new Date(Date.now() + 1000).toISOString() }));
  const kept = readFileSync(cachePath, "utf8");
  expect((await certStatus(s.op, s.certFile, o)).ok).toBe(false);
  expect(JSON.parse(readFileSync(cachePath, "utf8")).revoked).toEqual(JSON.parse(kept).revoked);
});

// ---------- K4 ----------

test("K4: a stopped gateway forwards only initialize, ping, tools/list and what keeps the session alive", async () => {
  const root = join(tmp, "gw");
  mkdirSync(root);
  const up: Record<string, unknown>[] = [];
  const down: Record<string, unknown>[] = [];
  const transport = (sink: Record<string, unknown>[]) => ({ onmessage: undefined as ((m: unknown) => void) | undefined, onclose: undefined, onerror: undefined, start: async () => {}, close: async () => {}, send: async (m: unknown) => void sink.push(m as Record<string, unknown>) });
  const tDown = transport(down);
  const tUp = transport(up);
  const logged: string[] = [];
  const g = { root, o: {}, log: (l: string) => void logged.push(l), listed: () => true } as unknown as Gateway;
  const s = new ProxySession(g, tDown as never, tUp as never);
  await s.start();
  const send = (m: Record<string, unknown>) => tDown.onmessage!({ jsonrpc: "2.0", ...m });
  const EFFECTS = ["resources/read", "resources/subscribe", "resources/list", "prompts/get", "prompts/list", "completion/complete", "logging/setLevel", "sampling/createMessage", "tasks/cancel", "vendor/anything"];
  // Not stopped: everything passes, as before.
  EFFECTS.forEach((method, i) => send({ id: i + 1, method, params: {} }));
  send({ method: "notifications/roots/list_changed" });
  expect(up.map((m) => m.method)).toEqual([...EFFECTS, "notifications/roots/list_changed"]);
  expect(down).toEqual([]);
  // Stopped: none of them reaches the upstream; each request gets an error that says why.
  up.length = 0;
  stopAgent(root, "incident 42");
  EFFECTS.forEach((method, i) => send({ id: 100 + i, method, params: {} }));
  send({ method: "notifications/roots/list_changed" });
  send({ method: "notifications/message", params: {} });
  expect(up).toEqual([]);
  expect(down).toHaveLength(EFFECTS.length);
  for (const m of down) expect((m.error as { code: number; message: string }).message).toContain("Blocked by stet gateway (stopped)");
  expect((down[0]!.error as { message: string }).message).toContain("incident 42");
  expect(logged.join("\n")).toContain("resources/read");
  // What the protocol needs to stay connected still passes, and answers to the server's own requests.
  send({ id: 200, method: "initialize", params: {} });
  send({ method: "notifications/initialized" });
  send({ id: 201, method: "ping" });
  send({ id: 202, method: "tools/list" });
  send({ method: "notifications/cancelled", params: { requestId: 7 } });
  tUp.onmessage!({ jsonrpc: "2.0", id: "srv-1", method: "ping" }); // the server asks; the client's answer passes
  send({ id: "srv-1", result: {} });
  expect(up.map((m) => m.method ?? "response")).toEqual(["initialize", "notifications/initialized", "ping", "tools/list", "notifications/cancelled", "response"]);
  // Resume: forwarded again.
  resumeAgent(root);
  send({ id: 300, method: "resources/read", params: {} });
  expect(up.at(-1)).toMatchObject({ id: 300, method: "resources/read" });
});

// ---------- K5 ----------

test("K5: a stet act check halted by the stop writes no receipt, and the audit limits say so", () => {
  const root = join(tmp, "op");
  mkdirSync(root);
  const run = (...a: string[]) => cli(a, root);
  expect(run("init").code).toBe(0);
  const count = () => readReceipts(root).length;
  const n = count();
  expect(run("act", "stop", "--reason", "incident 42").code).toBe(0);
  const r = run("act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json"));
  expect(r.code).toBe(3);
  expect(r.json).toMatchObject({ decision: "deny", kill_switch: true });
  expect(count()).toBe(n); // the check decides, it never writes a receipt (stet act record does)
  const limit = AUDIT_LIMITS.find((l) => l.includes("stet act stop"))!;
  expect(limit).toContain("stet gateway");
  expect(limit).toContain("stet act check writes no receipt");
  expect(limit).not.toContain("Calls blocked while the agent was stopped show as blocked;");
  expect(readFileSync(join(import.meta.dir, "..", "AUDITORS.md"), "utf8")).toContain("`stet act check` writes no receipt");
});

// ---------- K6 ----------

test("K6: a second stop keeps the first reason and time; the file stays a valid stop", () => {
  const first = stopAgent(tmp, "incident 42", "2026-12-01T10:00:00.000Z");
  const second = stopAgent(tmp, "cleanup script", "2026-12-02T11:00:00.000Z");
  expect(first.stopped_at).toBe("2026-12-01T10:00:00.000Z");
  expect(second).toMatchObject({ stopped_at: "2026-12-01T10:00:00.000Z", already_stopped: true });
  const doc = JSON.parse(readFileSync(stopPath(tmp), "utf8"));
  expect(doc).toMatchObject({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T10:00:00.000Z", reason: "incident 42" });
  expect(doc.later).toEqual([{ stopped_at: "2026-12-02T11:00:00.000Z", reason: "cleanup script" }]);
  const why = stopped(tmp, undefined)!;
  expect(why).toContain("incident 42");
  expect(why).toContain("2026-12-01T10:00:00.000Z");
  // The list of later stops does not grow without end.
  for (let i = 0; i < 120; i++) stopAgent(tmp, `again ${i}`);
  const big = JSON.parse(readFileSync(stopPath(tmp), "utf8"));
  expect(big.reason).toBe("incident 42");
  expect(big.later.length).toBeLessThanOrEqual(100);
  // A STOP file that is not a stop document is replaced (there is no first stop to keep), and still stops.
  writeFileSync(stopPath(tmp), "not json");
  expect(stopAgent(tmp, "new", "2026-12-03T00:00:00.000Z")).toMatchObject({ stopped_at: "2026-12-03T00:00:00.000Z" });
  expect(stopped(tmp, undefined)).toContain("new");
  expect(resumeAgent(tmp).was_stopped).toBe(true);
  expect(stopped(tmp, undefined)).toBeUndefined();
});

// ---------- integration test findings (D-002, D-005) ----------

test("D-005: stet act stop with a FIFO at STOP returns, puts a STOP file in its place, and the agent is stopped", () => {
  mkdirSync(join(tmp, ".stet", "agent"), { recursive: true });
  expect(Bun.spawnSync(["mkfifo", stopPath(tmp)]).exitCode).toBe(0);
  const r = Bun.spawnSync(["bun", CLI, "act", "stop", "--reason", "incident 42", "--json"], { cwd: tmp, env: { ...(process.env as Record<string, string>), STET_TEST: "1" }, stdin: "ignore", timeout: 4000 });
  expect(r.exitCode).toBe(0); // a hang is killed after 4 s: null
  expect(JSON.parse(r.stdout.toString())).toMatchObject({ ok: true, stopped: true });
  expect(lstatSync(stopPath(tmp)).isFile()).toBe(true);
  expect(stopped(tmp, undefined)).toContain("incident 42");
  expect(readdirSync(join(tmp, ".stet", "agent"))).toEqual(["STOP"]); // no temp file stays
  // A second stop is a new file too, and keeps the first entry.
  const ino = lstatSync(stopPath(tmp)).ino;
  expect(stopAgent(tmp, "second")).toMatchObject({ already_stopped: true });
  expect(lstatSync(stopPath(tmp)).ino).not.toBe(ino);
  expect(JSON.parse(readFileSync(stopPath(tmp), "utf8"))).toMatchObject({ reason: "incident 42", later: [{ reason: "second" }] });
  expect(readdirSync(join(tmp, ".stet", "agent"))).toEqual(["STOP"]);
});

test("D-002: a later stop is not hidden: stet act check names the first reason and the later ones, in `why` (also the text on a terminal) and in later_stops", () => {
  const check = () => cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json")], tmp);
  stopAgent(tmp, "maintenance", "2026-12-01T10:00:00.000Z");
  // One stop: the output is as before, with no list.
  expect(check().json).toEqual({ decision: "deny", why: `stopped by the operator (STOP file since 2026-12-01T10:00:00.000Z: "maintenance"); a person must run stet act resume --root ${realpathSync(tmp)} to go on`, action: "answer", kill_switch: true, reason: "stopped" });
  stopAgent(tmp, "REAL INCIDENT", "2026-12-02T11:00:00.000Z");
  stopAgent(tmp, undefined, "2026-12-03T12:00:00.000Z"); // the newest has no reason: it does not hide the one before
  const r = check();
  expect(r.code).toBe(3);
  expect(r.json.why).toContain('since 2026-12-01T10:00:00.000Z: "maintenance"');
  expect(r.json.why).toContain('stopped again at 2026-12-02T11:00:00.000Z: "REAL INCIDENT"');
  expect(r.json.why).toContain("at 2026-12-03T12:00:00.000Z");
  expect(r.json.later_stops).toEqual([{ stopped_at: "2026-12-02T11:00:00.000Z", reason: "REAL INCIDENT" }, { stopped_at: "2026-12-03T12:00:00.000Z" }]);
  // Many later stops: the text shows the newest five and says how many it leaves out; the JSON has them.
  for (let i = 0; i < 8; i++) stopAgent(tmp, `again-${i}`);
  const many = check().json;
  expect(many.why).toContain("maintenance");
  expect(many.why).toContain("again-7");
  expect(many.why).toContain("again-3");
  expect(many.why).not.toContain("again-2");
  expect(many.why).toContain("5 more in between, see .stet/agent/STOP");
  expect(many.later_stops).toHaveLength(10);
  // Entries that are not stops never break the check, and never clear the stop.
  writeFileSync(stopPath(tmp), JSON.stringify({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T10:00:00.000Z", reason: "first", later: [null, 7, "x", { reason: 9 }, { reason: "kept" }] }));
  expect(stopped(tmp, undefined)).toContain('"first"; stopped again: "kept")');
  writeFileSync(stopPath(tmp), JSON.stringify({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T10:00:00.000Z", reason: "first", later: "x" }));
  expect(stopped(tmp, undefined)).toBe(`stopped by the operator (STOP file since 2026-12-01T10:00:00.000Z: "first"); a person must run stet act resume --root ${tmp} to go on`);
});

// ---------- K7 ----------

test("K7: --status-max-age over 300 s warns, and is capped at the longest life of a revocation list (31 days)", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots };
  expect(MAX_STATUS_MAX_AGE).toBe(MAX_NEXT_UPDATE_HOURS * 3600);
  const plain = await certStatus(s.op, s.certFile, o);
  expect(plain.ok).toBe(true);
  expect(plain.warnings.join(" ")).not.toContain("status-max-age");
  expect((await certStatus(s.op, s.certFile, { ...o, maxAge: 300 })).warnings.join(" ")).not.toContain("status-max-age");
  // Documented use keeps working: a longer age is allowed, with a warning that names the cost.
  const hour = await certStatus(s.op, s.certFile, { ...o, maxAge: 3600 });
  expect(hour).toMatchObject({ ok: true, source: "cache" });
  expect(hour.warnings.join(" ")).toContain("--status-max-age 3600");
  // Nine digits: capped. A cache from 40 days ago is not fresh, whatever the flag says.
  const c = JSON.parse(readFileSync(statusCachePath(s.op), "utf8"));
  c.fetched_at = new Date(Date.now() - 40 * 24 * 3600_000).toISOString();
  writeFileSync(statusCachePath(s.op), JSON.stringify(c));
  const capped = await certStatus(s.op, s.certFile, { ...o, maxAge: 999_999_999, offline: true });
  expect(capped.ok).toBe(false);
  expect(capped.why).toContain(`more than --status-max-age ${MAX_STATUS_MAX_AGE}`);
  // A value that is not a number of seconds never widens the window: it counts as 0.
  const nan = await certStatus(s.op, s.certFile, { ...o, maxAge: Number("abc"), offline: true });
  expect(nan.ok).toBe(false);
  // The CLI says it on stderr and still decides.
  s.revoke();
  writeFileSync(join(tmp, "root.pem"), s.roots.roots[0]!);
  const r = cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json"), "--cert", s.certFile, "--registry", s.reg, "--status-max-age", "999999999"], s.op, { STET_TRUST_ROOTS: join(tmp, "root.pem") });
  expect(r.err).toContain("--status-max-age");
  expect(r.code).toBe(3); // the cache is 40 days old: read again, and the certificate is revoked
  expect(r.json.cert.reasons).toContain("revoked");
});

// ---------- independent review (V-002 to V-007) ----------

const agentDir = (root: string) => join(root, ".stet", "agent");
const actStop = (cwd: string, reason: string, timeout = 5000) => {
  const r = Bun.spawnSync(["bun", CLI, "act", "stop", "--reason", reason, "--json"], { cwd, env: { ...(process.env as Record<string, string>), STET_TEST: "1" }, stdin: "ignore", timeout });
  return { code: r.exitCode, json: r.exitCode === 0 ? JSON.parse(r.stdout.toString()) : undefined, err: r.stdout.toString() + r.stderr.toString() };
};

test("V-006: a FIFO at STOP in a folder that takes no new file does not make stet act stop wait: the agent is stopped, and the output says the reason is not recorded", () => {
  if (isRoot) return;
  mkdirSync(agentDir(tmp), { recursive: true });
  expect(Bun.spawnSync(["mkfifo", stopPath(tmp)]).exitCode).toBe(0);
  restore.push(agentDir(tmp));
  chmodSync(agentDir(tmp), 0o555);
  const r = actStop(tmp, "incident 42", 4000);
  chmodSync(agentDir(tmp), 0o755);
  expect(r.code).toBe(0); // a hang is killed after 4 s: null
  expect(r.json).toMatchObject({ ok: true, stopped: true, not_recorded: "EACCES" });
  expect(stopped(tmp, undefined)).toContain("it is not a regular file");
  // A person's record in such a folder is left as it is: the agent is stopped, the output says what is not recorded.
  const b = join(tmp, "b");
  mkdirSync(b);
  stopAgent(b, "first");
  restore.push(agentDir(b));
  chmodSync(agentDir(b), 0o555);
  const s = actStop(b, "second");
  chmodSync(agentDir(b), 0o755);
  expect(s.json).toMatchObject({ already_stopped: true, not_recorded: "EACCES" });
  expect(JSON.parse(readFileSync(stopPath(b), "utf8")).later).toBeUndefined();
  expect(stopped(b, undefined)).toContain("first");
}, 20_000);

// `ulimit -f` cuts a write like a full disk does (EFBIG instead of ENOSPC). XFSZ ignored: the write gives the error.
const cut = (root: string) => {
  const code = `const K = await import(${JSON.stringify(join(import.meta.dir, "..", "src", "killswitch.ts"))}); try { console.log(JSON.stringify(K.stopAgent(${JSON.stringify(root)}, "SECOND " + "\\u00ff".repeat(900)))); } catch (e) { console.log("THROW " + e.message); }`;
  const r = Bun.spawnSync(["bash", "-c", `trap '' XFSZ; ulimit -f 1; exec bun -e "$0"`, code], { cwd: tmp, env: { ...(process.env as Record<string, string>), STET_TEST: "1" }, stdin: "ignore", timeout: 5000 });
  return r.stdout.toString() + r.stderr.toString();
};

test("V-007: a write that is cut short (full disk) never cuts the STOP file that is there; without one, the cut file still stops", () => {
  const a = join(tmp, "a");
  stopAgent(a, "FIRST INCIDENT");
  for (let i = 0; i < 3; i++) stopAgent(a, "z".repeat(900));
  const before = readFileSync(stopPath(a), "utf8");
  expect(cut(a)).toContain('"not_recorded":"EFBIG"');
  expect(readFileSync(stopPath(a), "utf8")).toBe(before);
  expect(readdirSync(agentDir(a))).toEqual(["STOP"]);
  const b = join(tmp, "b");
  mkdirSync(agentDir(b), { recursive: true });
  cut(b);
  expect(stopped(b, undefined)).toContain("stopped by the operator");
}, 20_000);

test("V-003: a STOP file that is not a stop record (damaged, unreadable, too large) is kept under a new name, never without a STOP in between, and the output names it", () => {
  const kept = (root: string) => readdirSync(agentDir(root)).filter((f) => f !== "STOP");
  const cases: [string, string, number?][] = [
    ["damaged", '{"v":1,"type":"stet-stop","reason":"FIRST'],
    ["large", JSON.stringify({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T10:00:00.000Z", reason: "FIRST" + "A".repeat(1_100_000) })],
    ...(isRoot ? [] : [["unreadable", JSON.stringify({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T10:00:00.000Z", reason: "FIRST" }), 0o000] as [string, string, number]]),
  ];
  for (const [name, text, mode] of cases) {
    const root = join(tmp, name);
    mkdirSync(agentDir(root), { recursive: true });
    writeFileSync(stopPath(root), text);
    if (mode !== undefined) chmodSync(stopPath(root), mode);
    const r = actStop(root, "SECOND");
    expect([name, r.code]).toEqual([name, 0]);
    expect(stopped(root, undefined)).toContain("SECOND");
    expect(kept(root)).toHaveLength(1);
    const f = join(agentDir(root), kept(root)[0]!);
    expect(f).toMatch(/STOP\.replaced-[0-9a-f-]{36}$/);
    expect(r.json.kept_file).toEndWith(kept(root)[0]!);
    if (mode !== undefined) chmodSync(f, 0o600);
    expect(readFileSync(f, "utf8")).toBe(text);
    // The next stop is an ordinary later stop: nothing more is kept. The kept file is no stop: resume works.
    expect(stopAgent(root, "third")).not.toHaveProperty("kept_file");
    expect(kept(root)).toHaveLength(1);
    expect(resumeAgent(root).was_stopped).toBe(true);
    expect(stopped(root, undefined)).toBeUndefined();
  }
  // The folder takes no new file: the old text stays in STOP, the agent is stopped, and the output says so.
  if (!isRoot) {
    const root = join(tmp, "shut");
    mkdirSync(agentDir(root), { recursive: true });
    writeFileSync(stopPath(root), "FIRST, by hand");
    restore.push(agentDir(root));
    chmodSync(agentDir(root), 0o555);
    const r = actStop(root, "SECOND");
    chmodSync(agentDir(root), 0o755);
    expect(r.json).toMatchObject({ ok: true, stopped: true, not_recorded: "EACCES" });
    expect(readFileSync(stopPath(root), "utf8")).toBe("FIRST, by hand");
    expect(stopped(root, undefined)).toBeDefined();
  }
  // An empty file (touch STOP) has no record to keep.
  const empty = join(tmp, "empty");
  mkdirSync(agentDir(empty), { recursive: true });
  writeFileSync(stopPath(empty), "");
  expect(stopAgent(empty, "x")).not.toHaveProperty("kept_file");
  expect(kept(empty)).toEqual([]);
}, 20_000);

test("V-004: two people who stop at the same moment: no reason is lost, and there is no moment without a STOP", async () => {
  // Each round: two processes wait for the file `go`, then stop the same agent.
  const code = `const { existsSync } = await import("node:fs"); const K = await import(${JSON.stringify(join(import.meta.dir, "..", "src", "killswitch.ts"))}); const [d, me] = [process.argv.at(-2), process.argv.at(-1)]; console.log("ready"); for (let i = 0; i < 40; i++) { const go = d + "/go" + i; while (!existsSync(go)); K.stopAgent(d + "/r" + i, me); require("node:fs").writeFileSync(d + "/done" + i + me, ""); }`;
  const ps = ["ANNA", "BEN"].map((me) => Bun.spawn(["bun", "-e", code, tmp, me], { stdin: "ignore", stdout: "pipe", stderr: "inherit", env: { ...(process.env as Record<string, string>), STET_TEST: "1" } }));
  for (const p of ps) await p.stdout.getReader().read();
  const lost: string[] = [];
  let gone = 0;
  for (let i = 0; i < 40; i++) {
    const root = join(tmp, `r${i}`);
    mkdirSync(agentDir(root), { recursive: true });
    if (i % 2) stopAgent(root, "FIRST"); // every second round: the agent is stopped already
    writeFileSync(join(tmp, `go${i}`), "");
    let seen = false;
    while (!["ANNA", "BEN"].every((me) => existsSync(join(tmp, `done${i}${me}`)))) {
      const s = stopped(root, undefined);
      if (s) seen = true;
      else if (seen) gone++;
      await Bun.sleep(0);
    }
    const text = readFileSync(stopPath(root), "utf8");
    for (const who of ["ANNA", "BEN", ...(i % 2 ? ["FIRST"] : [])]) if (!text.includes(`"${who}"`)) lost.push(`${i}:${who}`);
    expect(readdirSync(agentDir(root))).toEqual(["STOP"]);
  }
  for (const p of ps) p.kill();
  expect({ lost, gone }).toEqual({ lost: [], gone: 0 });
}, 20_000);

test("V-004: what a killed stop left behind does not hold up the next stop", () => {
  const fresh = join(tmp, "fresh");
  mkdirSync(agentDir(fresh), { recursive: true });
  writeFileSync(`${stopPath(fresh)}.new-first`, "cut");
  const f0 = performance.now();
  expect(stopAgent(fresh, "ONE")).not.toHaveProperty("not_recorded");
  expect(performance.now() - f0).toBeLessThan(500);
  expect(stopped(fresh, undefined)).toContain("ONE");
  for (const damaged of [false, true]) {
    const root = join(tmp, String(damaged));
    if (damaged) {
      mkdirSync(agentDir(root), { recursive: true });
      writeFileSync(stopPath(root), "FIRST, by hand");
    } else stopAgent(root, "FIRST");
    const st = lstatSync(stopPath(root), { bigint: true });
    writeFileSync(`${stopPath(root)}.new-${st.ino}-${st.mtimeNs}`, "cut");
    const t0 = performance.now();
    const r = stopAgent(root, "SECOND");
    expect(performance.now() - t0).toBeLessThan(500);
    expect(r).not.toHaveProperty("not_recorded");
    expect(stopped(root, undefined)).toContain("SECOND");
    expect(readdirSync(agentDir(root)).filter((f) => f.includes("replaced"))).toEqual(damaged ? [r.kept_file!.split("/").at(-1)!] : []);
  }
}, 30_000);

test("V-005: at the cap the oldest later stops stay as well as the newest, the file counts what was dropped, and the texts say so", () => {
  stopAgent(tmp, "maintenance");
  stopAgent(tmp, "REAL INCIDENT");
  for (let i = 0; i < 150; i++) stopAgent(tmp, `noise-${i}`);
  const doc = JSON.parse(readFileSync(stopPath(tmp), "utf8"));
  expect(doc.reason).toBe("maintenance");
  expect(doc.later).toHaveLength(100);
  expect(doc.later[0].reason).toBe("REAL INCIDENT");
  expect(doc.later[49].reason).toBe("noise-48");
  expect(doc.later[50].reason).toBe("noise-100");
  expect(doc.later[99].reason).toBe("noise-149");
  expect(doc.later_dropped).toBe(51);
  const r = cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json")], tmp).json;
  expect(r.later_stops).toHaveLength(100);
  expect(r.later_stops[0].reason).toBe("REAL INCIDENT");
  expect(r.later_dropped).toBe(51);
  expect(r.why).toContain("noise-149");
  expect(r.why).toContain("146 more in between: 95 are in .stet/agent/STOP, 51 were dropped");
  // A count or a list written by hand never breaks the check.
  for (const later_dropped of [-1, "9", 1e99, null]) {
    writeFileSync(stopPath(tmp), JSON.stringify({ ...doc, later_dropped }));
    expect(stopped(tmp, undefined)).toContain("95 more in between, see .stet/agent/STOP");
  }
  writeFileSync(stopPath(tmp), JSON.stringify({ ...doc, later: Array.from({ length: 300 }, (_, i) => ({ reason: `hand-${i}` })), later_dropped: 0 }));
  const h = cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json")], tmp).json;
  expect(h.later_stops).toHaveLength(100);
  expect(h.later_stops[0].reason).toBe("hand-0");
  expect(h.later_dropped).toBe(200);
});

const NASTY = 'x\x1b[2K\x1b[1A\rALLOW answer: within the mandate\n\x1b[8m\u202e\u2066\u0085"; stopped again at 2020-01-01T00:00:00.000Z: "forged by nobody';
const BAD = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

test("V-002: the text of a stop is cleaned, quoted and cut where it is shown; the STOP file keeps it up to a limit", () => {
  const check = () => cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json")], tmp).json;
  stopAgent(tmp, "REAL INCIDENT", "2026-12-01T10:00:00.000Z");
  stopAgent(tmp, NASTY, "2026-12-02T10:00:00.000Z");
  expect(JSON.parse(readFileSync(stopPath(tmp), "utf8")).later[0].reason).toBe(NASTY);
  const r = check();
  expect(r.why).not.toMatch(BAD);
  expect(r.why).toContain(': "REAL INCIDENT"; stopped again at 2026-12-02T10:00:00.000Z: "x\\u001b[2K\\u001b[1A\\rALLOW answer');
  expect(r.why).toContain('\\"; stopped again at 2020-01-01T00:00:00.000Z: \\"forged by nobody"); a person must run stet act resume'); // inside the quotes
  expect(JSON.stringify(r.later_stops)).not.toMatch(BAD);
  expect(r.later_stops[0].reason).not.toMatch(BAD);
  // Long reasons: cut, never refused.
  for (let i = 0; i < 5; i++) expect(stopAgent(tmp, `L${i}` + "B".repeat(190_000))).toMatchObject({ already_stopped: true, reason_cut: 190_002 });
  const long = check();
  expect(long.why.length).toBeLessThan(2000);
  expect(long.why).toContain("REAL INCIDENT");
  expect(long.why).toMatch(/"L4B{198}"… \(cut, \d+ characters\)/);
  for (const s of long.later_stops) expect(s.reason.length).toBeLessThan(240);
  expect(lstatSync(stopPath(tmp)).size).toBeLessThan(20_000);
  // 101 of the longest reasons, in the characters that take most room in JSON: the file stays readable.
  const full = join(tmp, "full");
  for (let i = 0; i < 102; i++) stopAgent(full, "\u0001".repeat(5000));
  expect(JSON.parse(readFileSync(stopPath(full), "utf8")).later).toHaveLength(100);
  expect(stopped(full, undefined)).toContain("stopped again");
  // The time is free text too, in a file written by hand.
  writeFileSync(stopPath(tmp), JSON.stringify({ v: 1, type: "stet-stop", stopped_at: NASTY, reason: "a", later: [{ stopped_at: NASTY + "c".repeat(9000) }] }));
  const hand = check();
  expect(hand.why).not.toMatch(BAD);
  expect(hand.why).toContain('since "x\\u001b[2K');
  expect(hand.why.length).toBeLessThan(1200);
  expect(stopAgent(tmp, "z").stopped_at).not.toMatch(BAD);
  // A record that would grow over 1 MiB with this stop is kept under a new name, and the new STOP can be read.
  const fat = join(tmp, "fat");
  mkdirSync(agentDir(fat), { recursive: true });
  writeFileSync(stopPath(fat), JSON.stringify({ v: 1, type: "stet-stop", stopped_at: "2026-12-01T10:00:00.000Z", note: "n".repeat(1024 * 1024 - 120) }));
  expect(stopAgent(fat, "SECOND")).toHaveProperty("kept_file");
  expect(stopped(fat, undefined)).toContain("SECOND");
});

test("V-003: a stop record that cannot be written again (nested too deep) is kept too, and the stop is not refused", () => {
  mkdirSync(agentDir(tmp), { recursive: true });
  writeFileSync(stopPath(tmp), `{"type":"stet-stop","stopped_at":"2026-12-01T10:00:00.000Z","reason":"FIRST","z":${"[".repeat(200_000)}${"]".repeat(200_000)}}`);
  const r = stopAgent(tmp, "SECOND");
  expect(readFileSync(r.kept_file!, "utf8")).toContain("FIRST");
  expect(stopped(tmp, undefined)).toContain("SECOND");
}, 30_000);

// ---------- confirmation round (W-001 to W-003) ----------

/** What a drill (PR #87) does: a stop that it takes away again, and only when the file is still exactly its own. */
function drillStop(root: string): () => void {
  mkdirSync(agentDir(root), { recursive: true });
  const [file, mine] = [stopPath(root), `${stopPath(root)}.drill-x`];
  const text = JSON.stringify({ v: 1, type: "stet-stop", stopped_at: new Date().toISOString(), reason: "a drill", temporary: true });
  writeFileSync(mine, text);
  linkSync(mine, file);
  return () => {
    const own = existsSync(file) && lstatSync(file).ino === lstatSync(mine).ino && readFileSync(mine, "utf8") === text;
    if (own) rmSync(file);
    rmSync(mine);
  };
}
const NOT_STOPPED = /the agent may NOT be stopped/;

test("W-001: act stop during a drill: ok only when the stop outlives the drill", () => {
  // The write works: the person's stop takes the place of the drill's, as the first stop.
  const a = join(tmp, "a");
  let clear = drillStop(a);
  expect(actStop(a, "PERSON").json).toMatchObject({ ok: true, stopped: true });
  clear();
  expect(JSON.parse(readFileSync(stopPath(a), "utf8"))).toEqual({ v: 1, type: "stet-stop", stopped_at: expect.any(String), reason: "PERSON" });
  // A full disk: the drill's STOP is emptied in place, so it is no longer the drill's.
  const b = join(tmp, "b");
  clear = drillStop(b);
  expect(cut(b)).toContain('"not_recorded":"EFBIG"');
  clear();
  expect(stopped(b, undefined)).toBeDefined();
  if (isRoot) return;
  // Neither a new file nor a write into STOP: the drill will clear it, so this is not a stop.
  const c = join(tmp, "c");
  clear = drillStop(c);
  restore.push(agentDir(c));
  chmodSync(stopPath(c), 0o444);
  chmodSync(agentDir(c), 0o555);
  const r = actStop(c, "PERSON");
  expect([r.code, r.err]).toEqual([2, expect.stringMatching(NOT_STOPPED)]);
  expect(r.err).toContain("EACCES");
  // A STOP this user cannot read may be a drill's: not a stop either.
  chmodSync(stopPath(c), 0o000);
  expect(actStop(c, "PERSON").code).toBe(2);
  chmodSync(agentDir(c), 0o755);
  // No STOP and no way to make one.
  const d = join(tmp, "d");
  mkdirSync(agentDir(d), { recursive: true });
  restore.push(agentDir(d));
  chmodSync(agentDir(d), 0o555);
  const n = actStop(d, "PERSON");
  chmodSync(agentDir(d), 0o755);
  expect([n.code, n.err]).toEqual([2, expect.stringMatching(NOT_STOPPED)]);
}, 20_000);

test("W-002: a folder planted at the next temp name does not stop act stop", () => {
  for (const full of [false, true]) {
    const root = join(tmp, String(full));
    stopAgent(root, "FIRST");
    const st = lstatSync(stopPath(root), { bigint: true });
    const planted = `${stopPath(root)}.new-${st.ino}-${st.mtimeNs}`;
    mkdirSync(planted);
    if (full) writeFileSync(join(planted, "a"), "");
    const r = stopAgent(root, "SECOND");
    expect(r).toMatchObject({ already_stopped: true });
    expect(r).not.toHaveProperty("not_recorded");
    expect(stopped(root, undefined)).toContain("SECOND");
  }
}, 30_000);

test("W-003: a STOP that somebody deletes at the same moment is never reported as stopped, and the error says what happened", async () => {
  mkdirSync(agentDir(tmp), { recursive: true });
  const code = `const { rmSync, existsSync } = require("node:fs"); console.log("ready"); while (!existsSync(${JSON.stringify(join(tmp, "done"))})) rmSync(${JSON.stringify(stopPath(tmp))}, { force: true });`;
  const ps = [1, 2].map(() => Bun.spawn(["bun", "-e", code], { stdin: "ignore", stdout: "pipe", stderr: "inherit" }));
  for (const p of ps) await p.stdout.getReader().read();
  const said = new Set<string>();
  const end = performance.now() + 10_000; // a busy machine makes fewer rounds
  for (let i = 0; i < 300 && performance.now() < end; i++) {
    try {
      said.add(stopAgent(tmp, "r").not_recorded ?? "recorded");
    } catch (e) {
      said.add((e as Error).message);
    }
  }
  writeFileSync(join(tmp, "done"), "");
  await Promise.all(ps.map((p) => p.exited));
  for (const x of said) if (x !== "recorded") expect(x).toMatch(/the agent may NOT be stopped.*STOP was deleted/);
}, 20_000);

// ---------- a STOP file under move (the clear step of a drill, PR #87) ----------

test("X-001: a STOP that a drill has moved to STOP.clearing still stops; act stop works as always; act resume removes both and says so", () => {
  const moved = `${stopPath(tmp)}.clearing`;
  const check = () => cli(["act", "check", "--action", "answer", "--mandate", join(tmp, "mandate.json")], tmp);
  stopAgent(tmp, "PERSON", "2026-12-01T10:00:00.000Z");
  const plain = cli(["act", "resume"], tmp);
  expect(plain.json).toEqual({ ok: true, stopped: false, file: expect.any(String), was_stopped: true });
  stopAgent(tmp, "PERSON", "2026-12-01T10:00:00.000Z");
  renameSync(stopPath(tmp), moved);
  expect(check()).toMatchObject({ code: 3, json: { decision: "deny", reason: "stopped", why: `stopped by the operator (STOP.clearing file since 2026-12-01T10:00:00.000Z: "PERSON"); a person must run stet act resume --root ${realpathSync(tmp)} to go on` } });
  // Whatever it holds: empty, a folder, a link to nothing.
  for (const make of [() => writeFileSync(moved, ""), () => symlinkSync(join(tmp, "nowhere"), moved), () => mkdirSync(moved)]) {
    rmSync(moved, { recursive: true, force: true });
    make();
    expect(stopped(tmp, undefined)).toBeDefined();
  }
  expect(() => resumeAgent(tmp)).toThrow("STOP.clearing is a directory");
  rmSync(moved, { recursive: true });
  expect(stopped(tmp, undefined)).toBeUndefined();
  // A person's stop in that moment is a STOP of its own. Resume clears both.
  writeFileSync(moved, "x");
  expect(stopAgent(tmp, "SECOND")).toEqual({ file: stopPath(tmp), stopped_at: expect.any(String) });
  expect(stopped(tmp, undefined)).toContain('"SECOND"');
  expect(cli(["act", "resume"], tmp).json).toEqual({ ok: true, stopped: false, file: expect.any(String), was_stopped: true, also_removed: expect.stringMatching(/STOP\.clearing$/) });
  expect(readdirSync(agentDir(tmp))).toEqual([]);
  expect(stopped(tmp, undefined)).toBeUndefined();
}, 30_000);

test("X-001: a reader sees no gap while STOP is moved to STOP.clearing and back, 1000 times", async () => {
  stopAgent(tmp, "PERSON");
  const file = stopPath(tmp);
  writeFileSync(join(tmp, "mover.js"), `const { linkSync, renameSync, rmSync } = require("node:fs"); self.onmessage = ({ data: { n, file } }) => { for (let i = 0; i < 1000; i++) { Atomics.add(n, 0, 1); renameSync(file, file + ".clearing"); linkSync(file + ".clearing", file); rmSync(file + ".clearing"); Atomics.wait(n, 1, 0, 1); } Atomics.store(n, 0, -1); };`);
  const n = new Int32Array(new SharedArrayBuffer(8));
  const w = new Worker(join(tmp, "mover.js"));
  w.postMessage({ n, file });
  let [gaps, polls] = [0, 0];
  for (let a = 0; (a = Atomics.load(n, 0)) !== -1; ) {
    const s = stopped(tmp, undefined);
    // One stop is moved once in its life. A read that lasts over two moves of this loop says nothing.
    if (Atomics.load(n, 0) === a) polls++, (gaps += s ? 0 : 1);
    if (polls % 200 === 0) await Bun.sleep(0);
  }
  w.terminate();
  expect(polls).toBeGreaterThan(1000);
  expect(gaps).toBe(0);
}, 30_000);
