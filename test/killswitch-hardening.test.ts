// Kill switch and revocation status hardening (K1 to K7): every unknown state denies.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, verifyCert } from "../src/agentcert";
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
