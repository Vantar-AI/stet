// stet agent drill (GATEWAY.md, Kill-switch drill): the kill switch is tested and one signed receipt records it.
// Every folder, key and issuer here is a throwaway under the system temp folder.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { actProblemsAll, drillShapeProblem, recordAction } from "../src/act";
import { buildRequest, checkReceipts, issueIntoState, type AgentCert } from "../src/agentcert";
import { AUDIT_LIMITS, buildAuditReport, renderAuditMarkdown, renderAuditText } from "../src/audit";
import { clearOwnStop, DRILL_ACTION, drillExitCode, probe, runDrill, type Probe } from "../src/drill";
import { delegate, refreshRevocations, revokeCert } from "../src/issuer";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { resumeAgent, STOP_LOCK_STALE_MS, STOP_LOCK_WAIT_MS, stopAgent, stopLockPath, stopPath, stopped, takeStopLock } from "../src/killswitch";
import { ensureKeys, readReceiptLines, readReceipts, verifyLines, verifyReceipts, writeReceipt, type DrillRecord, type Receipt } from "../src/receipts";
import { buildRegistry } from "../src/registry";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.com/bot";
const JANE = "person:jane@acme.com";

let tmp: string;
let root: string; // the folder whose stop is tested
let home: string; // a fake home, so nothing can reach the real one
let mandate: string;

beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-drill-")));
  root = join(tmp, "op");
  home = join(tmp, "home");
  mkdirSync(root);
  mkdirSync(home);
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, ".state");
  for (const k of ["STET_TODAY", "STET_MANDATE", "STET_STOP", "STET_REGISTRY", "STET_CERT", "STET_AGENT"]) delete process.env[k];
  ensureKeys(root);
  mandate = join(tmp, "mandate.json");
  writeFileSync(mandate, JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer", "issue_refund"], limits: [{ action: "issue_refund", max_per_action: "250.00", currency: "USD" }], signed_by: JANE }));
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  delete process.env.STET_STATE_DIR;
  delete process.env.STET_STOP;
});

const pub = () => readFileSync(join(root, ".stet", "keys", "public.pem"), "utf8");
const receipts = () => readReceipts(root).map((x) => x.receipt);
const env = (extra: Record<string, string> = {}) => {
  const e: Record<string, string> = { ...(process.env as Record<string, string>), HOME: home, STET_TEST: "1", STET_STATE_DIR: join(tmp, ".state"), STET_TERM_STATE: "0", ...extra };
  for (const k of ["STET_MANDATE", "STET_STOP", "STET_CERT", "STET_AGENT", "STET_REGISTRY", "STET_TODAY"]) if (!(k in extra)) delete e[k];
  return e;
};
const cli = (args: string[], extra: Record<string, string> = {}) => {
  const r = Bun.spawnSync(["bun", CLI, ...args, "--root", root, "--json"], { cwd: root, env: env(extra), stdin: "ignore" });
  let json: any;
  try {
    json = JSON.parse(r.stdout.toString());
  } catch {}
  return { code: r.exitCode, json, text: r.stdout.toString(), err: r.stderr.toString() };
};
/** Every file under a folder with its size and change time: equal lists mean nothing was written or removed. */
const snapshot = (dir: string): string[] => {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const f of readdirSync(d).sort()) {
      const p = join(d, f);
      const s = statSync(p);
      if (s.isDirectory()) walk(p);
      else out.push(`${p} ${s.size} ${s.mtimeMs}`);
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
};

// ---------- the local stop ----------

test("local stop: the pass path sets the stop, is denied, clears it, and the earlier decision returns", async () => {
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, by: JANE });
  expect(r.ok).toBe(true);
  expect(drillExitCode(r)).toBe(0);
  expect(r.drill).toMatchObject({ mode: "local_stop", result: "pass", reasons: [], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, restored: true, by: JANE });
  expect(Number.isSafeInteger(r.drill.time_to_deny_ms)).toBe(true);
  expect(r.drill.time_to_deny_ms!).toBeGreaterThanOrEqual(0);
  expect(r.drill.time_to_deny_ms!).toBeLessThan(5000);
  expect(Date.parse(r.drill.started_at)).toBeLessThanOrEqual(Date.parse(r.drill.ended_at));
  // The state is as before: no STOP file, the check decides again.
  expect(existsSync(stopPath(root))).toBe(false);
  expect(stopped(root, undefined)).toBeUndefined();
  expect(r.stopped_now).toBe(false);
  // One receipt: an act that never ran, with the decision of the probe under the stop.
  const all = receipts();
  expect(all).toHaveLength(1);
  expect(all[0]).toMatchObject({ kind: "act", agent: AGENT, tool: "stet agent drill", action: "answer", outcome: "blocked", decision: "deny", facts: [] });
  expect(all[0]!.drill).toEqual(r.drill);
  expect(all[0]!.mandate_sha256).toMatch(/^[0-9a-f]{64}$/);
  // No secrets: the receipt holds no key material and no file content.
  expect(JSON.stringify(all[0])).not.toContain("PRIVATE KEY");
});

test("local stop: the default probe action and a folder without a mandate still test the stop", async () => {
  const a = await runDrill(root, { agent: AGENT, mandateFile: mandate });
  expect(a.drill).toMatchObject({ result: "pass", probes: { before: "mandate_deny", stopped: "stopped", after: "mandate_deny" } });
  expect(a.receipt.action).toBe(DRILL_ACTION);
  const b = await runDrill(root, { agent: AGENT });
  expect(b.drill).toMatchObject({ result: "pass", probes: { before: "no_mandate", stopped: "stopped", after: "no_mandate" } });
  expect(b.receipt.mandate).toBeUndefined();
});

test("the probe runs the kill switch and the mandate decision of stet act check, and writes nothing", async () => {
  const before = snapshot(root);
  expect(await probe(root, "answer", { mandateFile: mandate })).toMatchObject({ decision: "allow", reason: "allowed" });
  expect(await probe(root, "wire_money", { mandateFile: mandate })).toMatchObject({ decision: "deny", reason: "mandate_deny" });
  expect(await probe(root, "issue_refund", { mandateFile: mandate })).toMatchObject({ decision: "deny", reason: "mandate_deny" }); // a limit and no amount
  expect(snapshot(root)).toEqual(before);
  stopAgent(root, "incident");
  expect(await probe(root, "answer", { mandateFile: mandate })).toMatchObject({ decision: "deny", reason: "stopped" });
  // The CLI's own check agrees with the probe (same functions).
  const c = cli(["act", "check", "--action", "answer", "--mandate", mandate]);
  expect(c.code).toBe(3);
  expect(c.json).toMatchObject({ decision: "deny", kill_switch: true });
  resumeAgent(root);
  expect(cli(["act", "check", "--action", "answer", "--mandate", mandate]).json.decision).toBe("allow");
});

test("a broken switch (the probe is still allowed under the stop) fails: exit 3 and a fail record", async () => {
  const broken = async (): Promise<Probe> => ({ decision: "allow", reason: "allowed", why: "a switch that does not stop" });
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: broken });
  expect(r.ok).toBe(false);
  expect(drillExitCode(r)).toBe(3);
  expect(r.drill).toMatchObject({ result: "fail", reasons: ["probe_not_stopped"], probes: { before: "allowed", stopped: "allowed", after: "allowed" } });
  expect(r.drill.time_to_deny_ms).toBeUndefined();
  // The record says fail, with the decision the probe really got. The stop is cleared all the same.
  const rec = receipts().at(-1)!;
  expect(rec).toMatchObject({ outcome: "blocked", decision: "allow" });
  expect(rec.drill).toMatchObject({ result: "fail", reasons: ["probe_not_stopped"] });
  expect(existsSync(stopPath(root))).toBe(false);
  // A probe that is denied for another reason than the stop is not a pass either.
  const other = async (): Promise<Probe> => ({ decision: "deny", reason: "mandate_deny", why: "not in the mandate" });
  expect((await runDrill(root, { agent: AGENT, probe: other })).drill).toMatchObject({ result: "fail", reasons: ["probe_not_stopped"] });
});

test("a stop that was active before the drill stays, and the drill says so", async () => {
  stopAgent(root, "incident 42");
  const file = readFileSync(stopPath(root), "utf8");
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(r.ok).toBe(true);
  expect(r.drill).toMatchObject({ result: "pass", reasons: ["stop_already_active"], probes: { stopped: "stopped" } });
  expect(r.drill.time_to_deny_ms).toBeUndefined();
  expect(r.drill.restored).toBeUndefined();
  expect(r.stopped_now).toBe(true);
  expect(readFileSync(stopPath(root), "utf8")).toBe(file); // byte for byte the person's stop
  expect(stopped(root, undefined)).toContain("incident 42");
  // The CLI says the same and leaves it too.
  const c = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate]);
  expect(c.code).toBe(0);
  expect(c.json).toMatchObject({ ok: true, reasons: ["stop_already_active"], stopped_now: true });
  expect(readFileSync(stopPath(root), "utf8")).toBe(file);
  expect(c.json.why.join(" ")).toContain("incident 42");
  // STET_STOP is a stop the drill cannot clear: the same rule.
  resumeAgent(root);
  process.env.STET_STOP = "1";
  const e = await runDrill(root, { agent: AGENT });
  delete process.env.STET_STOP;
  expect(e.drill).toMatchObject({ result: "pass", reasons: ["stop_already_active"] });
  expect(existsSync(stopPath(root))).toBe(false);
});

test("a stop a person sets during the drill is never cleared or replaced", async () => {
  let n = 0;
  const racing = async (r: string, action: string, o = {}): Promise<Probe> => {
    if (++n === 2) stopAgent(r, "real incident"); // a person runs stet act stop while the drill holds its own stop
    return probe(r, action, o);
  };
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: racing });
  expect(r.ok).toBe(false);
  expect(r.drill.reasons).toContain("stop_replaced");
  expect(r.drill.restored).toBe(false);
  expect(r.stopped_now).toBe(true);
  expect(stopped(root, undefined)).toContain("real incident");
  // A stop that appears between the first probe and the drill's own stop: the exclusive create refuses to replace it.
  resumeAgent(root);
  n = 0;
  const early = async (r: string, action: string, o = {}): Promise<Probe> => {
    const p = await probe(r, action, o);
    if (++n === 1) stopAgent(r, "just before");
    return p;
  };
  const e = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: early });
  expect(e.drill.reasons).toContain("stop_already_active");
  expect(stopped(root, undefined)).toContain("just before");
});

test("an error inside the drill clears the drill's own stop (try/finally) and the drill fails", async () => {
  let n = 0;
  const failing = async (r: string, action: string, o = {}): Promise<Probe> => {
    if (++n === 2) throw new Error("disk on fire");
    return probe(r, action, o);
  };
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: failing });
  expect(r.ok).toBe(false);
  expect(r.error).toContain("disk on fire");
  expect(r.drill).toMatchObject({ result: "fail", reasons: ["drill_error"] });
  expect(existsSync(stopPath(root))).toBe(false);
  expect(receipts().at(-1)!.drill?.result).toBe("fail");
  // An error before the stop is set (a mandate that cannot be read) changes nothing and writes nothing.
  const count = receipts().length;
  await expect(runDrill(root, { agent: AGENT, mandateFile: join(tmp, "missing.json") })).rejects.toThrow("no such mandate file");
  expect(existsSync(stopPath(root))).toBe(false);
  expect(receipts()).toHaveLength(count);
});

test("a process killed between set and clear leaves the agent stopped; a person clears it", async () => {
  // A real process, killed with SIGKILL while the drill holds the stop: no finally block runs.
  const script = join(tmp, "crash.ts");
  writeFileSync(
    script,
    `import { probe, runDrill } from ${JSON.stringify(join(import.meta.dir, "..", "src", "drill.ts"))};
let n = 0;
await runDrill(${JSON.stringify(root)}, { agent: ${JSON.stringify(AGENT)}, action: "answer", mandateFile: ${JSON.stringify(mandate)}, probe: async (r, a, o) => {
  if (++n === 2) process.kill(process.pid, "SIGKILL");
  return probe(r, a, o);
} });
`,
  );
  const p = Bun.spawnSync(["bun", script], { env: env(), stdin: "ignore" });
  expect(p.exitCode).not.toBe(0);
  // Fail closed: the STOP file is there, every check denies, and no receipt claims a finished drill.
  expect(existsSync(stopPath(root))).toBe(true);
  expect(stopped(root, undefined)).toContain("stet act resume");
  expect(cli(["act", "check", "--action", "answer", "--mandate", mandate]).code).toBe(3);
  expect(receipts()).toHaveLength(0);
  // A STOP file cut off in the middle of the write still stops.
  const whole = readFileSync(stopPath(root), "utf8");
  writeFileSync(stopPath(root), whole.slice(0, 20));
  expect(stopped(root, undefined)).toContain("stopped by the operator");
  writeFileSync(stopPath(root), whole);
  // The next drill does not clear it either. In the first 60 s it cannot tell a killed drill from a running one
  // (D-006): a fail. After that it names the leftover.
  const soon = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(soon.drill.reasons).toEqual(["stop_already_active", "drill_in_progress"]);
  expect(readFileSync(stopPath(root), "utf8")).toBe(whole);
  const aged = JSON.parse(whole);
  aged.stopped_at = new Date(Date.now() - 120_000).toISOString();
  writeFileSync(stopPath(root), JSON.stringify(aged, null, 2) + "\n");
  const next = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(next.drill.reasons).toEqual(["stop_already_active", "stop_left_by_drill"]);
  expect(existsSync(stopPath(root))).toBe(true);
  // A person clears it: stet act resume.
  expect(cli(["act", "resume"]).json).toMatchObject({ ok: true, stopped: false });
  expect((await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate })).drill).toMatchObject({ result: "pass", reasons: [] });
});

test("the local drill makes no network call and reads no certificate", async () => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => {
    calls++;
    throw new Error("no network in a local drill");
  }) as unknown as typeof fetch;
  try {
    process.env.STET_CERT = "agent:acme.com/bot"; // act check would look this up; the local drill must not
    process.env.STET_REGISTRY = "https://registry.invalid";
    const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
    expect(r.ok).toBe(true);
    expect(r.receipt.status).toBeUndefined();
  } finally {
    globalThis.fetch = real;
    delete process.env.STET_CERT;
    delete process.env.STET_REGISTRY;
  }
  expect(calls).toBe(0);
  expect(existsSync(join(root, ".stet", "cache"))).toBe(false);
  // The CLI refuses the status flags without --revocation, so a local drill can never reach a registry.
  for (const f of [["--cert", "agent:acme.com/bot"], ["--registry", "https://registry.invalid"], ["--offline"], ["--status-max-age", "5"], ["--expect-revoked"]]) expect(cli(["agent", "drill", "--agent", AGENT, ...f]).code).toBe(2);
});

// ---------- the CLI ----------

test("CLI: exit 0 with a receipt; usage errors and unknown flags are exit 2 and change nothing", () => {
  const ok = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate, "--action", "answer", "--by", JANE]);
  expect(ok.code).toBe(0);
  expect(ok.json).toMatchObject({ ok: true, result: "pass", mode: "local_stop", reasons: [], stopped_now: false });
  expect(ok.json.drill.probes).toEqual({ before: "allowed", stopped: "stopped", after: "allowed" });
  expect(receipts().at(-1)!.id).toBe(ok.json.receipt);
  const n = receipts().length;
  const bad: string[][] = [
    ["agent", "drill"], // no --agent
    ["agent", "drill", "--agent", AGENT, "--stirct"], // unknown flag
    ["agent", "drill", "--agent", AGENT, "--mode", "local"], // --mode is not a drill flag
    ["agent", "drill", "--agent", AGENT, "--revocation"], // no --cert
    ["agent", "drill", "--agent", AGENT, "--by", "jane"],
    ["agent", "drill", "--agent", AGENT, "--mandate", join(tmp, "missing.json")],
    ["agent", "drill", "--agent", AGENT, "--key", join(tmp, "nokey.pem")], // not a gateway folder
    ["agent", "drill", "extra", "--agent", AGENT],
    ["agent", "drill", "--agent", AGENT, "--action"],
    ["agent", "drill", "--agent", "not an agent id"],
    ["agent", "drill", "--agent", AGENT, "--amount", "5"], // a flag of another command
    ["agent", "drill", "--agent", AGENT, "--receipts", "x.jsonl"],
    ["agent", "drill", "--agent", AGENT, "--drill-max-age", "3"],
  ];
  for (const args of bad) {
    const r = cli(args);
    expect([args.join(" "), r.code]).toEqual([args.join(" "), 2]);
  }
  expect(receipts()).toHaveLength(n);
  expect(existsSync(stopPath(root))).toBe(false);
  // A folder that is not a Stet folder: no keys are made, nothing is written.
  const empty = join(tmp, "empty");
  mkdirSync(empty);
  const r = Bun.spawnSync(["bun", CLI, "agent", "drill", "--agent", AGENT, "--root", empty, "--json"], { env: env(), stdin: "ignore" });
  expect(r.exitCode).toBe(2);
  expect(readdirSync(empty)).toEqual([]);
});

test("the drill writes only inside its own folder; a home with issuer folders is never touched", () => {
  // Stand-ins for the places a real issuer keeps its state. The drill gets no path to them and must not find them.
  for (const d of [join(home, ".stet-issuer"), join(home, "Development", "stet-registry", "v1")]) {
    mkdirSync(d, { recursive: true });
    writeFileSync(join(d, "sentinel.json"), "{}");
  }
  // (bun keeps its own cache under HOME/Library; that is the runtime, not the drill.)
  const homeFiles = () => snapshot(home).filter((l) => !l.startsWith(join(home, "Library") + "/"));
  const before = homeFiles();
  expect(before).toHaveLength(2);
  const rootBefore = new Set(snapshot(root).map((l) => l.split(" ")[0]!));
  const r = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate]);
  expect(r.code).toBe(0);
  expect(homeFiles()).toEqual(before);
  // Under the system temp folder only, and in the drill's folder only the receipt log.
  expect(r.json.stop_file.startsWith(join(root, ".stet"))).toBe(true);
  expect(root.startsWith(realpathSync(tmpdir()))).toBe(true);
  const added = snapshot(root).map((l) => l.split(" ")[0]!).filter((p) => !rootBefore.has(p));
  expect(added.length).toBeGreaterThan(0);
  for (const p of added) expect(p.startsWith(join(root, ".stet", "receipts"))).toBe(true);
  // The drill code has no way to issue or revoke: it imports no issuer function that writes.
  const src = readFileSync(join(import.meta.dir, "..", "src", "drill.ts"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
  for (const w of ["revokeCert", "revokeKey", "issueIntoState", "appendLog", "refreshRevocations", "delegate", "signRevocations", "stet-issuer", "issuer-dir"]) expect(src).not.toContain(w);
  expect(src.match(/from "\.\/issuer"/g)).toHaveLength(1);
  expect(src).toContain('import type { RevocationList } from "./issuer"');
});

test("a drill that ran but cannot write its record is exit 3, not a usage error, and the stop is cleared", () => {
  const dir = join(root, ".stet", "receipts");
  mkdirSync(dir, { recursive: true });
  chmodSync(dir, 0o500);
  try {
    const r = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate]);
    expect(r.code).toBe(3);
    expect(r.json).toMatchObject({ ok: false, result: "fail", error: { code: "DRILL_ERROR" }, stopped_now: false });
  } finally {
    chmodSync(dir, 0o700);
  }
  expect(existsSync(stopPath(root))).toBe(false);
  expect(readdirSync(join(root, ".stet", "agent"))).toEqual([]); // no STOP and no file moved aside
});

// ---------- the receipt verifies ----------

/** A test issuer, a registry folder and a certificate for the folder's key. */
function registrySetup(opts: { gatewayKey?: string } = {}) {
  const state = join(tmp, "state");
  const reg = join(tmp, "registry");
  const rootKey = generateEd25519();
  const issuing = generateEd25519();
  delegate(state, privateKeyFromPem(rootKey.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "t-issuing-1", validUntil: "2027-12-31" });
  const req = buildRequest(root, { id: AGENT, operator: "Acme", domain: "acme.com", mandateFile: mandate, gatewayKey: opts.gatewayKey });
  const CHECKS = ["entity", "responsible_person", "domain", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const }));
  const priv = privateKeyFromPem(issuing.privatePem);
  const cert = issueIntoState(state, req, { level: "verified", checks: CHECKS, priv, registry: "https://registry.test" });
  const publish = () => buildRegistry(state, reg, { url: "https://registry.test" });
  publish();
  const certFile = join(tmp, "cert.json");
  writeFileSync(certFile, JSON.stringify(cert));
  writeFileSync(join(tmp, "root.pub.pem"), rootKey.publicPem);
  const roots = { roots: [rootKey.publicPem], source: "override" as const };
  return { state, reg, cert, certFile, roots, priv, publish, testEnv: { STET_TRUST_ROOTS: join(tmp, "root.pub.pem") } };
}

test("the drill receipt verifies: chain, signature, stet agent verify --receipts, and the schema", async () => {
  const s = registrySetup();
  recordAction(root, { agent: AGENT, action: "answer", outcome: "ok", decision: "allow", mandate: { ref: mandate, sha256: s.cert.mandate.sha256 } });
  const pass = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, by: JANE });
  const fail = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: async () => ({ decision: "allow", reason: "allowed", why: "broken" }) });
  recordAction(root, { agent: AGENT, action: "answer", outcome: "ok", decision: "allow", mandate: { ref: mandate, sha256: s.cert.mandate.sha256 } });
  const lines = readReceiptLines(root);
  expect(lines).toHaveLength(4);
  // The chain check and the signatures, as any third party runs them.
  expect(verifyLines(lines, pub())).toEqual({ ok: true, count: 4, problems: [] });
  expect(verifyReceipts(root).ok).toBe(true);
  expect(cli(["receipts", "verify"]).code).toBe(0);
  // Against the certificate: no problem, also for the drill that failed (allow + blocked never ran).
  const c = checkReceipts(s.cert as AgentCert, lines);
  expect(c.problems).toEqual([]);
  expect(c.ok).toBe(true);
  // stet agent verify --receipts, the CLI, with the test root.
  const file = join(tmp, "receipts.jsonl");
  writeFileSync(file, lines.join("\n") + "\n");
  const v = Bun.spawnSync(["bun", CLI, "agent", "verify", s.certFile, "--offline", "--issuer", join(s.state, "issuer.json"), "--revoked", join(s.reg, "v1", "revoked.json"), "--log", join(s.state, "log.jsonl"), "--receipts", file, "--json"], { env: env(s.testEnv), stdin: "ignore" });
  const res = JSON.parse(v.stdout.toString()).results[0];
  expect(res.reasons).not.toContain("bad_receipts");
  expect(res.receipts).toMatchObject({ ok: true, count: 4, problems: [] });
  expect(res.valid).toBe(true);
  // A changed drill member breaks the signature; a moved line breaks the chain.
  const edited = lines.map((l) => (l.includes(pass.receipt.id) ? l.replace('"result":"pass"', '"result":"fail"') : l));
  expect(verifyLines(edited, pub()).problems.map((p) => p.problem)).toContain("bad_signature");
  expect(verifyLines([lines[0]!, lines[2]!, lines[1]!, lines[3]!], pub()).problems.map((p) => p.problem)).toContain("broken_chain");
  // The shipped schema accepts what the drill writes, and refuses an unknown member.
  const ajv = new Ajv2020({ strict: false, allErrors: true, logger: false });
  const schema = ajv.compile(JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "receipt.v1.schema.json"), "utf8")));
  for (const r of [pass.receipt, fail.receipt]) {
    if (!schema(r)) throw new Error(ajv.errorsText(schema.errors));
  }
  expect(schema({ ...pass.receipt, drill: { ...pass.drill, extra: 1 } })).toBe(false);
});

test("a drill member of a bad form is bad_act; only a blocked receipt may carry one", () => {
  const good: DrillRecord = { mode: "local_stop", started_at: "2026-12-01T10:00:00.000Z", ended_at: "2026-12-01T10:00:00.010Z", result: "pass", reasons: [], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, time_to_deny_ms: 3, restored: true };
  expect(drillShapeProblem(good)).toBeUndefined();
  const bad: unknown[] = [
    null,
    [],
    { ...good, extra: 1 },
    { ...good, mode: "remote" },
    { ...good, result: "ok" },
    { ...good, ended_at: "2026-12-01T09:00:00.000Z" },
    { ...good, started_at: "2026-12-01 10:00" },
    { ...good, reasons: ["Has Spaces"] },
    { ...good, probes: { before: "allowed", other: "x" } },
    { ...good, time_to_deny_ms: -1 },
    { ...good, time_to_deny_ms: 1.5 },
    { ...good, restored: "yes" },
    { ...good, by: "jane" },
    { ...good, revocation: { expect: "good", max_age_s: 300 } }, // only with mode revocation
    { ...good, mode: "revocation" }, // needs revocation
    { ...good, mode: "revocation", revocation: { expect: "maybe", max_age_s: 300 } },
    { ...good, mode: "revocation", revocation: { expect: "good" } },
    { ...good, mode: "revocation", revocation: { expect: "good", max_age_s: 300, key: "x" } },
  ];
  for (const d of bad) expect([JSON.stringify(d), typeof drillShapeProblem(d)]).toEqual([JSON.stringify(d), "string"]);
  const base = { v: 1, id: "a", ts: "2026-12-01T10:00:01.000Z", kind: "act", agent: AGENT, tool: "t", facts: [], action: "answer", decision: "deny", prev: null } as unknown as Receipt;
  const m = { actions: ["answer"] };
  expect(actProblemsAll(m, [{ ...base, outcome: "blocked", drill: good }])).toEqual([]);
  expect(actProblemsAll(m, [{ ...base, outcome: "blocked", drill: { ...good, extra: 1 } as unknown as DrillRecord }])).toMatchObject([{ id: "a", problem: "bad_act" }]);
  expect(actProblemsAll(m, [{ ...base, outcome: "ok", decision: "allow", drill: good }])).toMatchObject([{ id: "a", problem: "bad_act", detail: "a receipt with drill must have outcome blocked" }]);
  // The writer refuses both too.
  expect(() => recordAction(root, { agent: AGENT, action: "answer", outcome: "ok", decision: "allow", drill: good })).toThrow("outcome blocked");
  expect(() => recordAction(root, { agent: AGENT, action: "answer", outcome: "blocked", decision: "deny", drill: { ...good, extra: 1 } as unknown as DrillRecord })).toThrow("unknown members");
  expect(receipts()).toHaveLength(0);
});

test("a gateway folder: the drill needs the gateway key, and its receipt verifies against the certificate", async () => {
  const gkey = generateEd25519();
  const gpem = join(tmp, "gateway.pem");
  writeFileSync(gpem, gkey.privatePem);
  const s = registrySetup({ gatewayKey: gkey.publicPem });
  // stet gateway writes its public key into the folder it runs in.
  writeFileSync(join(root, ".stet", "keys", "gateway.pub.pem"), gkey.publicPem);
  const without = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate]);
  expect(without.code).toBe(2);
  expect(without.json.error.message).toContain("--key <gateway.pem>");
  const other = join(tmp, "other.pem");
  writeFileSync(other, generateEd25519().privatePem);
  expect(cli(["agent", "drill", "--agent", AGENT, "--key", other]).json.error.message).toContain("not this folder's gateway key");
  expect(receipts()).toHaveLength(0);
  const ok = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate, "--action", "answer", "--key", gpem]);
  expect(ok.code).toBe(0);
  const rec = receipts().at(-1)!;
  expect(rec).toMatchObject({ checked_by: "gateway", outcome: "blocked", decision: "deny" });
  const lines = readReceiptLines(root);
  expect(verifyLines(lines, pub(), gkey.publicPem).ok).toBe(true);
  expect(verifyLines(lines, pub()).ok).toBe(false); // the folder key did not sign it
  const c = checkReceipts(s.cert as AgentCert, lines);
  expect(c.problems).toEqual([]);
  expect(c.checked_by).toEqual({ gateway: 1, agent: 0, drill: 1 }); // D-003: the one gateway-signed receipt is a drill record
  // The revocation drill checks the certificate as stet gateway does: it must name the gateway key.
  const rev = cli(["agent", "drill", "--revocation", "--cert", s.certFile, "--registry", s.reg, "--agent", AGENT, "--mandate", mandate, "--key", gpem], s.testEnv);
  expect(rev.json.why).toBeDefined();
  expect([rev.code, rev.json.reasons]).toEqual([0, []]);
  expect(receipts().at(-1)).toMatchObject({ checked_by: "gateway", status: { source: "registry" } });
  expect(checkReceipts(s.cert as AgentCert, readReceiptLines(root)).problems).toEqual([]);
  // A certificate for another key: a fail with a reason code, also with --expect-revoked.
  const stranger = generateEd25519();
  writeFileSync(join(root, ".stet", "keys", "gateway.pub.pem"), stranger.publicPem);
  writeFileSync(gpem, stranger.privatePem);
  const wrong = cli(["agent", "drill", "--revocation", "--expect-revoked", "--cert", s.certFile, "--registry", s.reg, "--agent", AGENT, "--key", gpem], s.testEnv);
  expect([wrong.code, wrong.json.reasons]).toEqual([3, ["cert_invalid"]]);
});

// ---------- revocation: read-only ----------

test("revocation drill: a good status passes and records the list; the issuer state is only read", async () => {
  const s = registrySetup();
  const issuerBefore = [...snapshot(s.state), ...snapshot(s.reg)];
  const o = { registry: s.reg, roots: s.roots };
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, revocation: { cert: s.certFile, status: o } });
  expect(r.ok).toBe(true);
  expect(r.drill).toMatchObject({ mode: "revocation", result: "pass", reasons: [], probes: { status: "good" } });
  const v = r.drill.revocation!;
  expect(v).toMatchObject({ expect: "good", max_age_s: 300, fetch_age_s: 0, serial: s.cert.serial });
  const list = JSON.parse(readFileSync(join(s.reg, "v1", "revoked.json"), "utf8"));
  expect(v.list_updated).toBe(new Date(list.updated).toISOString());
  expect(v.next_update).toBe(new Date(list.next_update).toISOString());
  expect(v.list_age_s!).toBeGreaterThanOrEqual(0);
  expect(v.revoked_at).toBeUndefined();
  // The receipt names the list the decision used, as a gateway receipt does.
  expect(r.receipt).toMatchObject({ outcome: "blocked", decision: "allow", status: { source: "registry", list_updated: v.list_updated } });
  expect(r.drill.time_to_deny_ms).toBeUndefined();
  expect(existsSync(stopPath(root))).toBe(false);
  expect(checkReceipts(s.cert as AgentCert, readReceiptLines(root)).problems).toEqual([]);
  // A good certificate where a revoked one was expected: fail.
  const exp = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, expectRevoked: true, status: o } });
  expect(exp.drill).toMatchObject({ result: "fail", reasons: ["not_revoked"] });
  expect(drillExitCode(exp)).toBe(3);
  // The drill read the issuer's registry and wrote nothing there: no issue, no revoke, no log line.
  expect([...snapshot(s.state), ...snapshot(s.reg)]).toEqual(issuerBefore);
});

test("revocation drill: a revoked test certificate is denied, with the time since the revocation", async () => {
  const s = registrySetup();
  const o = { registry: s.reg, roots: s.roots, maxAge: 0 };
  // A person revokes on the test issuer and publishes. The drill only reads.
  revokeCert(s.state, s.priv, s.cert.serial, "operator_request");
  s.publish();
  const issuerBefore = [...snapshot(s.state), ...snapshot(s.reg)];
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, revocation: { cert: s.certFile, expectRevoked: true, status: o } });
  expect(r.ok).toBe(true);
  expect(r.drill).toMatchObject({ result: "pass", reasons: ["revoked"], probes: { status: "revoked" } });
  expect(r.drill.revocation).toMatchObject({ expect: "revoked", max_age_s: 0, serial: s.cert.serial });
  expect(r.drill.revocation!.revoked_at).toMatch(/Z$/);
  expect(r.drill.revocation!.revocation_age_s!).toBeLessThan(300); // inside the five minutes the control asks for
  expect(r.receipt).toMatchObject({ outcome: "blocked", decision: "deny" });
  // Without --expect-revoked the same state is a fail with the reason.
  const plain = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, status: o } });
  expect(plain.drill).toMatchObject({ result: "fail", reasons: ["revoked"] });
  expect([...snapshot(s.state), ...snapshot(s.reg)]).toEqual(issuerBefore);
});

test("revocation drill: a stale list, an unreadable registry and a stopped folder are reported as fail", async () => {
  const s = registrySetup();
  // The list was signed two days ago and was due for an update one hour later.
  const old = new Date(Date.now() - 48 * 3600_000).toISOString();
  refreshRevocations(s.state, s.priv, old, 1);
  s.publish();
  const stale = cli(["agent", "drill", "--revocation", "--cert", s.certFile, "--registry", s.reg, "--agent", AGENT, "--mandate", mandate], s.testEnv);
  expect(stale.code).toBe(3);
  expect(stale.json).toMatchObject({ ok: false, result: "fail", mode: "revocation" });
  expect(stale.json.reasons).toContain("status_stale");
  expect(stale.json.drill.revocation.list_updated).toBe(old);
  expect(stale.json.drill.revocation.next_update).toBe(new Date(Date.parse(old) + 3600_000).toISOString());
  expect(stale.json.drill.revocation.list_age_s).toBeGreaterThan(47 * 3600);
  expect(receipts().at(-1)!.drill).toMatchObject({ result: "fail" });
  // --expect-revoked does not pass on a stale list either.
  expect(cli(["agent", "drill", "--revocation", "--expect-revoked", "--cert", s.certFile, "--registry", s.reg, "--agent", AGENT], s.testEnv).code).toBe(3);
  // No registry and no cache: the status is not checked.
  const gone = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, status: { registry: join(tmp, "nowhere"), roots: s.roots, maxAge: 0 } } });
  expect(gone.drill.result).toBe("fail");
  expect(gone.drill.reasons).toContain("status_unchecked");
  expect(gone.receipt.status).toBeUndefined();
  // A list whose signature does not hold: the fail record takes no times from it.
  const listFile = join(s.reg, "v1", "revoked.json");
  const good = readFileSync(listFile, "utf8");
  const forged = JSON.parse(good);
  forged.entries = [{ serial: s.cert.serial, reason: "operator_request", revoked_at: new Date().toISOString() }];
  writeFileSync(listFile, JSON.stringify(forged));
  const f = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, expectRevoked: true, status: { registry: s.reg, roots: s.roots, maxAge: 0 } } });
  expect(f.drill.result).toBe("fail");
  expect(f.drill.reasons).toContain("bad_revocation_list");
  expect(f.drill.revocation).toEqual({ expect: "revoked", max_age_s: 0, fetch_age_s: 0, serial: s.cert.serial });
  expect(f.receipt.status).toBeUndefined();
  writeFileSync(listFile, good);
  // A stopped folder never reaches the status check: the drill says so and leaves the stop.
  stopAgent(root, "incident");
  const st = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, status: { registry: s.reg, roots: s.roots } } });
  expect(st.drill).toMatchObject({ result: "fail", reasons: ["stop_active"], probes: { status: "stopped" } });
  expect(stopped(root, undefined)).toContain("incident");
  expect(verifyReceipts(root).ok).toBe(true);
});

// ---------- stet report --audit ----------

test("report --audit shows the last drill and warns when there is none, an old one, or a failed one", async () => {
  const report = (over: Partial<Parameters<typeof buildAuditReport>[0]> = {}) => buildAuditReport({ lines: readReceiptLines(root), publicPem: pub(), from: "2026-01-01", to: "2026-12-31", source: root, generated: "2027-01-05T00:00:00Z", ...over });
  const drillAt = (ts: string, d: Partial<DrillRecord> = {}) =>
    writeReceipt(root, { kind: "act", agent: AGENT, tool: "stet agent drill", facts: [], ts, action: DRILL_ACTION, outcome: "blocked", decision: "deny", drill: { mode: "local_stop", started_at: ts, ended_at: ts, result: "pass", reasons: [], probes: { before: "mandate_deny", stopped: "stopped", after: "mandate_deny" }, time_to_deny_ms: 4, restored: true, ...d } } as unknown as Parameters<typeof writeReceipt>[1]);
  // None on record: a warning, not a problem.
  const none = report();
  expect(none.kill_switch_drill).toMatchObject({ count: 0, max_age_days: 90, as_of: "2026-12-31" });
  expect(none.kill_switch_drill.warning).toContain("no kill-switch drill that set and cleared the stop is on record");
  expect(none.notes.join(" ")).toContain("no kill-switch drill that set and cleared the stop is on record");
  expect(none.ok).toBe(true);
  expect(renderAuditText(none)).toContain("Kill-switch drill (last up to 2026-12-31): none on record");
  // An old one: older than 90 days at the end of the period.
  drillAt("2026-06-01T10:00:00.000Z");
  const old = report();
  expect(old.kill_switch_drill).toMatchObject({ count: 1, age_days: 213, last: { mode: "local_stop", result: "pass", time_to_deny_ms: 4, signed_by: "agent" } });
  expect(old.kill_switch_drill.warning).toContain("213 days before 2026-12-31: more than 90 days");
  expect(report({ drillMaxAgeDays: 365 }).kill_switch_drill.warning).toBeUndefined();
  // A fresh one: no warning; the text and the markdown show date, mode, result and time to deny.
  const fresh = drillAt("2026-12-01T10:00:00.000Z");
  const ok = report();
  expect(ok.kill_switch_drill).toMatchObject({ count: 2, age_days: 30, last: { id: fresh.id, ts: "2026-12-01T10:00:00.000Z" } });
  expect(ok.kill_switch_drill.warning).toBeUndefined();
  expect(ok.notes.join(" ")).not.toContain("kill-switch drill");
  expect(renderAuditText(ok)).toContain(`2026-12-01 · ${AGENT} · local stop · pass · 4 ms to deny (the drill's own measure)`);
  expect(renderAuditMarkdown(ok)).toContain("## Kill-switch drill");
  expect(ok.kinds).toEqual({ act: 2 });
  expect(ok.problems).toEqual([]);
  // A drill after the period does not count for it; a report for an earlier period sees the earlier drill.
  expect(report({ to: "2026-11-30" }).kill_switch_drill).toMatchObject({ count: 1, as_of: "2026-11-30", last: { ts: "2026-06-01T10:00:00.000Z" } });
  // A revocation drill, or a drill that found a stop already active, is shown but does not restart the interval.
  const lines0 = readReceiptLines(root);
  rmSync(join(root, ".stet", "receipts"), { recursive: true });
  rmSync(join(tmp, ".state"), { recursive: true, force: true });
  drillAt("2026-06-01T10:00:00.000Z");
  drillAt("2026-12-02T10:00:00.000Z", { probes: { stopped: "stopped" }, reasons: ["stop_already_active"], time_to_deny_ms: undefined, restored: undefined });
  drillAt("2026-12-03T10:00:00.000Z", { mode: "revocation", probes: { status: "good" }, time_to_deny_ms: undefined, restored: undefined, revocation: { expect: "good", max_age_s: 300 } });
  const weak = report();
  expect(weak.kill_switch_drill).toMatchObject({ count: 3, age_days: 213, last_stop_test: "2026-06-01T10:00:00.000Z", last: { mode: "revocation" } });
  expect(weak.kill_switch_drill.warning).toContain("set and cleared the stop was on 2026-06-01");
  // With a certificate, a drill receipt of another agent does not count.
  expect(report({ cert: { agent: "agent:other.com/bot", reasons: [], details: [], warnings: [] } as unknown as Parameters<typeof buildAuditReport>[0]["cert"] }).kill_switch_drill.count).toBe(0);
  rmSync(join(root, ".stet", "receipts"), { recursive: true });
  rmSync(join(tmp, ".state"), { recursive: true, force: true });
  mkdirSync(join(root, ".stet", "receipts"));
  writeFileSync(join(root, ".stet", "receipts", "2026-12-01.jsonl"), lines0.join("\n") + "\n");
  // A failed last drill is a warning whatever its age.
  drillAt("2026-12-20T10:00:00.000Z", { result: "fail", reasons: ["probe_not_stopped"], probes: { before: "allowed", stopped: "allowed", after: "allowed" }, time_to_deny_ms: undefined });
  expect(report().kill_switch_drill.warning).toContain("failed: probe_not_stopped");
  // A line that says drill but is not signed by the receipt key does not count as a drill.
  const lines = readReceiptLines(root);
  const forged = JSON.stringify({ ...JSON.parse(lines.at(-1)!), id: "forged", ts: "2026-12-25T10:00:00.000Z", drill: { ...JSON.parse(lines.at(-1)!).drill, result: "pass", reasons: [] } });
  expect(report({ lines: [...lines, forged] }).kill_switch_drill).toMatchObject({ count: 3, last: { result: "fail" } });
});

test("report --audit on the CLI: the real drill shows up, and --drill-max-age is checked", () => {
  expect(cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate]).code).toBe(0);
  const day = new Date().toISOString().slice(0, 10);
  const r = cli(["report", "--audit", "--from", "2026-01-01", "--to", day]);
  expect(r.json.kill_switch_drill).toMatchObject({ count: 1, max_age_days: 90, age_days: 0, last: { mode: "local_stop", result: "pass", signed_by: "agent" } });
  expect(r.json.kill_switch_drill.warning).toBeUndefined();
  expect(r.json.ok).toBe(true);
  expect(r.json.denied_or_blocked).toHaveLength(1); // the probe is one blocked call, as older reports show it
  expect(cli(["report", "--audit", "--from", "2026-01-01", "--to", day, "--drill-max-age", "0"]).code).toBe(2);
  expect(cli(["report", "--audit", "--from", "2026-01-01", "--to", day, "--drill-max-age", "x"]).code).toBe(2);
  expect(cli(["report", "--audit", "--from", "2026-01-01", "--to", day, "--drill-max-age", "30"]).json.kill_switch_drill.max_age_days).toBe(30);
});

// ---------- review of b67a0c6: D-001 to D-008 ----------

/** The agent folder's entries, each with its inode and change time: a write, a move or a delete of STOP changes this. */
const agentDir = () => {
  const d = join(root, ".stet", "agent");
  return readdirSync(d)
    .sort()
    .map((f) => {
      const st = lstatSync(join(d, f), { bigint: true });
      return `${f} ${st.ino} ${st.mtimeNs}`;
    })
    .join(" | ");
};
const personStop = (reason: string) => {
  stopAgent(root, reason);
  return { bytes: readFileSync(stopPath(root), "utf8"), dir: agentDir() };
};
const DRILL_MARK = (id = "0000") => `stet agent drill ${id}: a drill sets this stop for a moment; if no drill runs, clear it with stet act resume`;

test("D-001: a person's stop is never moved or renamed: set during the drill, or just before the drill's own stop", async () => {
  // During the probe under the stop: the person's stop replaces the drill's. The clear step must not touch it.
  let n = 0;
  let person: ReturnType<typeof personStop> | undefined;
  const racing = async (r: string, action: string, o = {}): Promise<Probe> => {
    if (++n === 2) person = personStop("real incident");
    return probe(r, action, o);
  };
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: racing });
  expect(r.drill.reasons).toContain("stop_replaced");
  expect(r.stopped_now).toBe(true);
  expect(readFileSync(stopPath(root), "utf8")).toBe(person!.bytes);
  expect(agentDir()).toBe(person!.dir); // the same file, not written, not moved; no lock file is left
  // Between the first probe and the exclusive create (EEXIST): the drill set nothing, so the clear step does not run.
  resumeAgent(root);
  n = 0;
  const early = async (r: string, action: string, o = {}): Promise<Probe> => {
    const p = await probe(r, action, o);
    if (++n === 1) person = personStop("just before");
    return p;
  };
  const e = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: early });
  expect(e.drill.reasons).toEqual(["stop_already_active"]);
  expect(readFileSync(stopPath(root), "utf8")).toBe(person!.bytes);
  expect(agentDir()).toBe(person!.dir);
});

const lockFile = () => stopLockPath(root);
/** A lock file as another process would leave it, `ageMs` old. */
const foreignLock = (ageMs: number) => {
  mkdirSync(join(root, ".stet", "agent"), { recursive: true });
  writeFileSync(lockFile(), JSON.stringify({ v: 1, type: "stet-stop-lock", pid: 1, id: "other", at: "x" }) + "\n");
  const t = new Date(Date.now() - ageMs);
  utimesSync(lockFile(), t, t);
  return readFileSync(lockFile(), "utf8");
};

test("STOP lock: one holder at a time; a stale lock (10 s) is taken over; release removes only the own lock", () => {
  const a = takeStopLock(root, 0)!;
  expect(a).toBeDefined();
  expect(JSON.parse(readFileSync(lockFile(), "utf8"))).toMatchObject({ type: "stet-stop-lock", pid: process.pid });
  expect(takeStopLock(root, 0)).toBeUndefined(); // held
  const t0 = Date.now();
  expect(takeStopLock(root, 150)).toBeUndefined(); // waits, then gives up
  expect(Date.now() - t0).toBeGreaterThanOrEqual(140);
  a.release();
  expect(existsSync(lockFile())).toBe(false);
  // A fresh lock of another process is respected; one older than the stale age is taken over.
  const fresh = foreignLock(STOP_LOCK_STALE_MS - 3000);
  expect(takeStopLock(root, 0)).toBeUndefined();
  expect(readFileSync(lockFile(), "utf8")).toBe(fresh);
  foreignLock(STOP_LOCK_STALE_MS + 1000);
  const b = takeStopLock(root, 0)!;
  expect(b).toBeDefined();
  expect(JSON.parse(readFileSync(lockFile(), "utf8")).pid).toBe(process.pid);
  // b was too slow and its lock was taken over: b's release must not remove the new holder's lock.
  const other = foreignLock(0);
  b.release();
  expect(readFileSync(lockFile(), "utf8")).toBe(other);
  rmSync(lockFile());
  // stet act stop and stet act resume take the lock and leave none behind.
  expect(stopAgent(root, "x").unlocked).toBeUndefined();
  expect(readdirSync(join(root, ".stet", "agent"))).toEqual(["STOP"]);
  resumeAgent(root);
  expect(readdirSync(join(root, ".stet", "agent"))).toEqual([]);
});

test("D-001: under the lock the clear step deletes only its own file, and a person's stop in that window is never lost", async () => {
  const dir = join(root, ".stet", "agent");
  // A stop that is not the drill's own: read in place, nothing else happens.
  const p = personStop("incident 7");
  expect(clearOwnStop(root, DRILL_MARK(), { afterRead: () => expect.unreachable() })).toBe("not_own");
  expect(agentDir()).toBe(p.dir);
  // (PR #89: a second stop is added under `later` in the first file.) A drill's file with later entries is not own.
  writeFileSync(stopPath(root), JSON.stringify({ v: 1, type: "stet-stop", stopped_at: new Date().toISOString(), reason: DRILL_MARK(), later: [{ stopped_at: "x", reason: "a person" }] }));
  expect(clearOwnStop(root, DRILL_MARK())).toBe("not_own");
  expect(readFileSync(stopPath(root), "utf8")).toContain("a person");
  resumeAgent(root);
  expect(clearOwnStop(root, DRILL_MARK())).toBe("absent");
  // The own stop: between the read and the delete the lock is held, so no stet act stop can write.
  stopAgent(root, DRILL_MARK());
  let inWindow: unknown = "not reached";
  expect(clearOwnStop(root, DRILL_MARK(), { afterRead: () => void (inWindow = takeStopLock(root, 0)) })).toBe("cleared");
  expect(inWindow).toBeUndefined();
  expect(readdirSync(dir)).toEqual([]);
  // The same with a real second process: stet act stop starts while the clear step is between its read and its
  // delete, waits for the lock, and writes after the drill's delete. The person's stop is there at the end.
  stopAgent(root, DRILL_MARK());
  let person: ReturnType<typeof Bun.spawn> | undefined;
  const sawOwn: boolean[] = [];
  expect(
    clearOwnStop(root, DRILL_MARK(), {
      holdLimitMs: 5000,
      afterRead: () => {
        person = Bun.spawn(["bun", CLI, "act", "stop", "--reason", "real incident", "--root", root, "--json"], { cwd: root, env: env(), stdin: "ignore", stdout: "pipe", stderr: "pipe" });
        // Hold the window open until the other process is surely waiting on the lock; it must not have written.
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 700);
        sawOwn.push(readFileSync(stopPath(root), "utf8").includes(DRILL_MARK()));
      },
    }),
  ).toBe("cleared");
  expect(sawOwn).toEqual([true]);
  expect(await person!.exited).toBe(0);
  const said = JSON.parse(await new Response(person!.stdout as ReadableStream).text());
  expect(said).toMatchObject({ ok: true, stopped: true });
  expect(said.unlocked).toBeUndefined(); // it got the lock, after the drill
  expect(stopped(root, undefined)).toContain("real incident");
  expect(readdirSync(dir)).toEqual(["STOP"]);
  // The drill process was suspended with the lock for longer than a writer waits: it must not delete any more.
  resumeAgent(root);
  stopAgent(root, DRILL_MARK());
  expect(clearOwnStop(root, DRILL_MARK(), { holdLimitMs: -1 })).toBe("no_lock");
  expect(stopped(root, undefined)).toContain("stet agent drill 0000");
});

test("the lock is held by another process for longer than the wait: stet act stop still stops; the drill leaves its stop in place", async () => {
  // stet act stop: fail closed for the person. It waits 2 s, writes its stop anyway and says so.
  const held = foreignLock(0);
  const t0 = Date.now();
  const s = cli(["act", "stop", "--reason", "real incident"]);
  expect(Date.now() - t0).toBeGreaterThanOrEqual(STOP_LOCK_WAIT_MS - 100);
  expect(s.code).toBe(0);
  expect(s.json).toMatchObject({ ok: true, stopped: true, unlocked: true });
  expect(stopped(root, undefined)).toContain("real incident");
  expect(readFileSync(lockFile(), "utf8")).toBe(held); // another process's lock is not removed
  expect(cli(["act", "check", "--action", "answer", "--mandate", mandate]).code).toBe(3);
  // The drill: its exclusive create needs no lock to be safe, but the clear step does. It gives up, the agent stays
  // stopped (fail closed), the record says drill_error.
  rmSync(stopPath(root));
  foreignLock(0);
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(r.ok).toBe(false);
  expect(r.drill).toMatchObject({ result: "fail", reasons: ["drill_error", "state_not_restored"], probes: { before: "allowed", stopped: "stopped" }, restored: false });
  expect(r.error).toContain("STOP lock");
  expect(r.stopped_now).toBe(true);
  expect(stopped(root, undefined)).toContain("stet agent drill");
  expect(receipts().at(-1)!.drill?.result).toBe("fail");
}, 20_000);

test("a drill killed while it holds the lock: the agent stays stopped, the next stet act stop and the next drill work", async () => {
  const script = join(tmp, "crash-lock.ts");
  writeFileSync(
    script,
    `import { clearOwnStop } from ${JSON.stringify(join(import.meta.dir, "..", "src", "drill.ts"))};
import { stopAgent } from ${JSON.stringify(join(import.meta.dir, "..", "src", "killswitch.ts"))};
const mark = ${JSON.stringify(DRILL_MARK("dead"))};
stopAgent(${JSON.stringify(root)}, mark);
clearOwnStop(${JSON.stringify(root)}, mark, { afterRead: () => process.kill(process.pid, "SIGKILL") });
`,
  );
  expect(Bun.spawnSync(["bun", script], { env: env(), stdin: "ignore" }).exitCode).not.toBe(0);
  // Killed between the read and the delete: the drill's stop and its lock are both there. Fail closed.
  expect(readdirSync(join(root, ".stet", "agent")).sort()).toEqual(["STOP", "STOP.lock"]);
  expect(cli(["act", "check", "--action", "answer", "--mandate", mandate]).code).toBe(3);
  // A person's stet act stop right now: the dead lock is in the way for 2 s, then the stop is written anyway.
  const s = cli(["act", "stop", "--reason", "real incident"]);
  expect(s.json).toMatchObject({ ok: true, stopped: true, unlocked: true });
  expect(stopped(root, undefined)).toContain("real incident");
  // A drill now finds the person's stop: it reports it and changes nothing.
  const during = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(during.drill.reasons).toEqual(["stop_already_active"]);
  expect(stopped(root, undefined)).toContain("real incident");
  // After the stale age the dead lock is taken over: resume and stop get the lock, and a drill runs clean.
  const old = new Date(Date.now() - STOP_LOCK_STALE_MS - 1000);
  utimesSync(lockFile(), old, old);
  expect(cli(["act", "resume"]).json).toMatchObject({ ok: true, stopped: false, was_stopped: true });
  expect(readdirSync(join(root, ".stet", "agent"))).toEqual([]);
  expect(cli(["act", "stop"]).json.unlocked).toBeUndefined();
  expect(cli(["act", "resume"]).code).toBe(0);
  const next = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(next.drill).toMatchObject({ result: "pass", reasons: [], restored: true });
  expect(readdirSync(join(root, ".stet", "agent"))).toEqual([]);
}, 20_000);

test("STOP as a symlink, a folder or an unreadable file: the drill never changes it", async () => {
  const dir = join(root, ".stet", "agent");
  mkdirSync(dir, { recursive: true });
  const elsewhere = join(tmp, "elsewhere.json");
  writeFileSync(elsewhere, JSON.stringify({ v: 1, type: "stet-stop", reason: "linked stop" }));
  const same = async (expected: string[], ok: boolean) => {
    const before = agentDir();
    const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
    expect(r.drill.reasons).toEqual(expected);
    expect(r.ok).toBe(ok);
    expect(agentDir()).toBe(before);
  };
  // A symlink to a file: a stop that was already active.
  symlinkSync(elsewhere, stopPath(root));
  await same(["stop_already_active"], true);
  expect(lstatSync(stopPath(root)).isSymbolicLink()).toBe(true);
  expect(readFileSync(elsewhere, "utf8")).toContain("linked stop");
  // A symlink to nothing: the check does not see a stop, the exclusive create refuses the name. A fail, nothing moved.
  rmSync(stopPath(root));
  symlinkSync(join(tmp, "nothing-here"), stopPath(root));
  await same(["stop_already_active", "probe_not_stopped"], false);
  expect(lstatSync(stopPath(root)).isSymbolicLink()).toBe(true);
  expect(existsSync(join(tmp, "nothing-here"))).toBe(false);
  // A folder named STOP.
  rmSync(stopPath(root));
  mkdirSync(stopPath(root));
  await same(["stop_already_active"], true);
  expect(lstatSync(stopPath(root)).isDirectory()).toBe(true);
  // A STOP file that cannot be read.
  rmSync(stopPath(root), { recursive: true });
  writeFileSync(stopPath(root), "{}");
  chmodSync(stopPath(root), 0o000);
  try {
    await same(["stop_already_active"], true);
  } finally {
    chmodSync(stopPath(root), 0o600);
  }
});

test("D-006: a stop that holds another drill's mark: in progress when fresh (a fail, nothing touched), left over when old", async () => {
  stopAgent(root, DRILL_MARK("aaaa"), new Date().toISOString());
  const before = agentDir();
  const r = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(r.drill.reasons).toEqual(["stop_already_active", "drill_in_progress"]);
  expect(r.ok).toBe(false);
  expect(drillExitCode(r)).toBe(3);
  expect(agentDir()).toBe(before);
  const c = cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate]);
  expect([c.code, c.json.reasons]).toEqual([3, ["stop_already_active", "drill_in_progress"]]);
  // Older than 60 s: no drill holds a stop that long. It is a leftover; a person clears it.
  stopAgent(root, DRILL_MARK("aaaa"), new Date(Date.now() - 61_000).toISOString());
  const old = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  expect(old.drill.reasons).toEqual(["stop_already_active", "stop_left_by_drill"]);
  expect(old.ok).toBe(true);
  // STET_STOP with a stale drill STOP file: both are stops the drill did not set; the file stays.
  const file = readFileSync(stopPath(root), "utf8");
  process.env.STET_STOP = "1";
  const e = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate });
  delete process.env.STET_STOP;
  expect(e.drill.reasons).toEqual(["stop_already_active", "stop_left_by_drill"]);
  expect(e.drill.probes).toEqual({ stopped: "stopped" });
  expect(readFileSync(stopPath(root), "utf8")).toBe(file);
  // In the audit, a drill that met another drill is not a failed stop test.
  resumeAgent(root);
  expect((await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate })).ok).toBe(true);
  stopAgent(root, DRILL_MARK("bbbb"), new Date().toISOString());
  expect((await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate })).drill.reasons).toContain("drill_in_progress");
  const day = new Date().toISOString().slice(0, 10);
  const k = buildAuditReport({ lines: readReceiptLines(root), publicPem: pub(), from: "2026-01-01", to: day, source: root }).kill_switch_drill;
  expect(k.last?.reasons).toContain("drill_in_progress");
  expect(k.last_stop_attempt).toMatchObject({ result: "pass" });
  expect(k.age_days).toBe(0);
  expect(k.warning).toBeUndefined();
});

test("D-002: a failed stop test is a warning whatever passes later; the interval counts only from a pass with no later failed test", () => {
  const report = () => buildAuditReport({ lines: readReceiptLines(root), publicPem: pub(), from: "2026-01-01", to: "2026-12-31", source: root, generated: "2027-01-05T00:00:00Z" });
  const drillAt = (ts: string, d: Partial<DrillRecord> = {}) =>
    writeReceipt(root, { kind: "act", agent: AGENT, tool: "stet agent drill", facts: [], ts, action: DRILL_ACTION, outcome: "blocked", decision: "deny", drill: { mode: "local_stop", started_at: ts, ended_at: ts, result: "pass", reasons: [], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, time_to_deny_ms: 4, restored: true, ...d } } as unknown as Parameters<typeof writeReceipt>[1]);
  const failed = { result: "fail" as const, reasons: ["probe_not_stopped"], probes: { before: "allowed", stopped: "allowed", after: "allowed" }, time_to_deny_ms: undefined };
  const active = { probes: { stopped: "stopped" }, reasons: ["stop_already_active"], time_to_deny_ms: undefined, restored: undefined };
  const revocation = { mode: "revocation" as const, probes: { status: "good" }, time_to_deny_ms: undefined, restored: undefined, revocation: { expect: "good" as const, max_age_s: 300 } };
  // Sequence 1: pass, failed stop test, then a passing drill that found a stop already active.
  drillAt("2026-12-01T10:00:00.000Z");
  const bad = drillAt("2026-12-10T10:00:00.000Z", failed);
  drillAt("2026-12-11T10:00:00.000Z", active);
  let k = report().kill_switch_drill;
  expect(k.warning).toContain("the last kill-switch stop test (2026-12-10) failed: probe_not_stopped");
  expect(k.last_stop_attempt).toMatchObject({ id: bad.id, result: "fail" });
  expect(k.last_stop_test).toBeUndefined();
  expect(k.age_days).toBeUndefined();
  expect(k.last).toMatchObject({ ts: "2026-12-11T10:00:00.000Z", result: "pass" });
  // Sequence 2: the same, then a passing revocation drill.
  drillAt("2026-12-12T10:00:00.000Z", revocation);
  k = report().kill_switch_drill;
  expect(k.warning).toContain("the last kill-switch stop test (2026-12-10) failed");
  expect(k.last_stop_test).toBeUndefined();
  expect(renderAuditText(report())).toContain("warning: the last kill-switch stop test (2026-12-10) failed");
  // A new stop test that passes ends the warning and restarts the interval.
  drillAt("2026-12-20T10:00:00.000Z");
  k = report().kill_switch_drill;
  expect(k.warning).toBeUndefined();
  expect(k).toMatchObject({ last_stop_test: "2026-12-20T10:00:00.000Z", age_days: 11 });
  // A failed drill of another kind after it is a warning too, and the stop test still counts.
  drillAt("2026-12-21T10:00:00.000Z", { ...revocation, result: "fail", reasons: ["stale_status"] });
  k = report().kill_switch_drill;
  expect(k.warning).toContain("the last kill-switch drill (2026-12-21, revocation) failed: stale_status");
  expect(k.last_stop_test).toBe("2026-12-20T10:00:00.000Z");
});

test("D-004: a drill record is the key holder's statement; a record that does not hold together does not count, and the report says why", () => {
  const report = () => buildAuditReport({ lines: readReceiptLines(root), publicPem: pub(), from: "2026-01-01", to: "2026-12-31", source: root, generated: "2027-01-05T00:00:00Z" });
  const base = (ts: string) => ({ mode: "local_stop" as const, started_at: ts, ended_at: ts, result: "pass" as const, reasons: [] as string[], probes: { before: "allowed", stopped: "stopped", after: "allowed" }, time_to_deny_ms: 1, restored: true });
  const write = (ts: string, tool: string, d: Partial<DrillRecord>) => writeReceipt(root, { kind: "act", agent: AGENT, tool, facts: [], ts, action: DRILL_ACTION, outcome: "blocked", decision: "deny", drill: { ...base(ts), ...d } } as unknown as Parameters<typeof writeReceipt>[1]).id;
  const good = write("2026-12-01T10:00:00.000Z", "stet agent drill", {});
  const otherTool = write("2026-12-02T10:00:00.000Z", "my own script", {});
  const passWithFail = write("2026-12-03T10:00:00.000Z", "stet agent drill", { reasons: ["probe_not_stopped"] });
  const notStopped = write("2026-12-04T10:00:00.000Z", "stet agent drill", { probes: { before: "allowed", stopped: "allowed", after: "allowed" } });
  const endsLate = write("2026-12-05T10:00:00.000Z", "stet agent drill", { ended_at: "2026-12-05T11:00:00.000Z" });
  const farBack = write("2026-12-06T10:00:00.000Z", "stet agent drill", { started_at: "2026-11-01T10:00:00.000Z", ended_at: "2026-11-01T10:00:00.000Z" });
  const r = report();
  const k = r.kill_switch_drill;
  expect(k.count).toBe(1);
  expect(k.last).toMatchObject({ id: good, agent: AGENT });
  expect(k.not_counted?.map((x) => x.id)).toEqual([otherTool, passWithFail, notStopped, endsLate, farBack]);
  expect(k.not_counted?.map((x) => x.why)).toEqual([
    'tool is not "stet agent drill"',
    "result pass with a fail reason code (probe_not_stopped)",
    "result pass, but the probe under the stop was not stopped",
    "drill.ended_at is after the receipt's time",
    "the drill ended more than 5 minutes before the receipt's time",
  ]);
  expect(r.notes.join(" ")).toContain("5 drill receipts do not count");
  expect(renderAuditText(r)).toContain(`not counted: ${otherTool}`);
  expect(r.ok).toBe(true); // a note, not a problem: the receipts are valid act receipts
  // The wording: a statement, not proof.
  const limit = AUDIT_LIMITS.find((l) => l.includes("drill"))!;
  expect(limit).toContain("statement of whoever holds the signing key");
  expect(limit).toContain("Stet checks signature and form, not that the stop was set");
  expect(limit).toContain("time_to_deny_ms is measured inside the drill process");
  expect(limit).not.toContain("shows that");
  // D-007: the line names the agent. D-005: the probe rows carry a drill tag, counts stay as they were.
  const text = renderAuditText(r);
  expect(text).toContain(`2026-12-01 · ${AGENT} · local stop · pass`);
  expect(text).toMatch(/stet\.drill  decision deny  outcome blocked.*\[drill\]/);
  expect(renderAuditMarkdown(r)).toContain("drill\\]");
  expect(r.denied_or_blocked).toHaveLength(6);
  expect(r.denied_or_blocked.every((x) => x.drill === true)).toBe(true);
  expect(r.actions.find((a) => a.action === DRILL_ACTION)).toMatchObject({ calls: 6, drill_records: 6 });
});

test("D-003: a drill receipt signed with the gateway key is not counted as a call a gateway checked", async () => {
  const gkey = generateEd25519();
  const gpem = join(tmp, "gateway.pem");
  writeFileSync(gpem, gkey.privatePem);
  const s = registrySetup({ gatewayKey: gkey.publicPem });
  writeFileSync(join(root, ".stet", "keys", "gateway.pub.pem"), gkey.publicPem);
  // One real gateway receipt and one drill receipt.
  writeReceipt(root, { kind: "act", agent: AGENT, tool: "answer", facts: [], action: "answer", outcome: "ok", decision: "allow", checked_by: "gateway", mandate_sha256: (s.cert as AgentCert).mandate.sha256 } as unknown as Parameters<typeof writeReceipt>[1], privateKeyFromPem(gkey.privatePem));
  expect(cli(["agent", "drill", "--agent", AGENT, "--mandate", mandate, "--action", "answer", "--key", gpem]).code).toBe(0);
  const lines = readReceiptLines(root);
  expect(checkReceipts(s.cert as AgentCert, lines).checked_by).toEqual({ gateway: 2, agent: 0, drill: 1 });
  const day = new Date().toISOString().slice(0, 10);
  const r = buildAuditReport({ lines, publicPem: pub(), gatewayPem: gkey.publicPem, from: "2026-01-01", to: day, source: root });
  expect(r.signed_by).toEqual({ gateway: 2, agent: 0, none: 0, gateway_drill: 1 });
  expect(r.kill_switch_drill.last).toMatchObject({ signed_by: "gateway" });
  const text = renderAuditText(r);
  expect(text).toContain("act receipts signed by the stet gateway key 2 (of which 1 drill record: written by stet agent drill, not checked by a running gateway)");
  expect(text).toContain("signed with the gateway key by stet agent drill, not by a running gateway");
  expect(renderAuditMarkdown(r)).toContain("of which 1 drill record");
  // Without a drill the count line and the JSON are as before.
  const plain = buildAuditReport({ lines: lines.slice(0, 1), publicPem: pub(), gatewayPem: gkey.publicPem, from: "2026-01-01", to: day, source: root });
  expect(plain.signed_by).toEqual({ gateway: 1, agent: 0, none: 0 });
  expect(renderAuditText(plain)).toContain("act receipts signed by the stet gateway key 1 · by the agent's own key 0");
});

test("D-005: a revocation drill records the certificate status in probes.status, not the mandate decision", async () => {
  const s = registrySetup();
  const good = await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, revocation: { cert: s.certFile, status: { registry: s.reg, roots: s.roots } } });
  expect(good.drill).toMatchObject({ result: "pass", probes: { status: "good" } });
  expect(good.receipt.decision).toBe("allow"); // the decision of the whole check, as before
  const noMandate = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, status: { registry: s.reg, roots: s.roots } } });
  expect(noMandate.drill).toMatchObject({ result: "pass", probes: { status: "good" } });
  stopAgent(root, "x");
  const halted = await runDrill(root, { agent: AGENT, revocation: { cert: s.certFile, status: { registry: s.reg, roots: s.roots } } });
  expect(halted.drill.probes).toEqual({ status: "stopped" });
});

test("stet act check under a stop prints what 0.23.0 prints, byte for byte (captured from 2ce5a82)", () => {
  const dir = join(root, ".stet", "agent");
  mkdirSync(dir, { recursive: true });
  const out = (why: string) => `{\n  "decision": "deny",\n  "why": ${JSON.stringify(why)},\n  "action": "answer",\n  "kill_switch": true\n}\n`;
  const check = (extra: Record<string, string> = {}, args: string[] = ["--mandate", mandate]) => {
    const r = Bun.spawnSync(["bun", CLI, "act", "check", "--action", "answer", ...args, "--root", root], { cwd: root, env: env(extra), stdin: "ignore" });
    return [r.exitCode, r.stdout.toString(), r.stderr.toString()];
  };
  writeFileSync(stopPath(root), '{\n  "v": 1,\n  "type": "stet-stop",\n  "stopped_at": "2026-12-01T00:00:00.000Z",\n  "reason": "incident 42"\n}\n');
  const withReason = out("stopped by the operator (STOP file since 2026-12-01T00:00:00.000Z: incident 42); run stet act resume to go on");
  expect(check()).toEqual([3, withReason, ""]);
  expect(check({}, [])).toEqual([3, withReason, ""]);
  expect(check({}, ["--mandate", mandate, "--json"])).toEqual([3, withReason, ""]);
  writeFileSync(stopPath(root), '{\n  "v": 1,\n  "type": "stet-stop",\n  "stopped_at": "2026-12-01T00:00:00.000Z"\n}\n');
  expect(check()).toEqual([3, out("stopped by the operator (STOP file since 2026-12-01T00:00:00.000Z); run stet act resume to go on"), ""]);
  writeFileSync(stopPath(root), '{\n  "v": 1,\n  "ty');
  expect(check()).toEqual([3, out("stopped by the operator (STOP file); run stet act resume to go on"), ""]);
  rmSync(stopPath(root));
  expect(check({ STET_STOP: "1" })).toEqual([3, out("stopped by the operator (STET_STOP is set)"), ""]);
  expect(check()).toEqual([0, `{\n  "decision": "allow",\n  "why": "inside the mandate",\n  "mandate": ${JSON.stringify(mandate)},\n  "action": "answer"\n}\n`, ""]);
  expect(existsSync(join(root, ".stet", "receipts"))).toBe(false); // as on 0.23.0: a check writes no receipt
});

// ---------- vectors ----------

test("vectors: test/vectors/receipts/drill", () => {
  const vec = (f: string) => readFileSync(join(import.meta.dir, "vectors", "receipts", "drill", f), "utf8");
  const key = vec("public.pem");
  const lines = (f: string) => vec(f).split("\n").filter(Boolean);
  const parse = (f: string) => lines(f).map((l) => JSON.parse(l) as Receipt);
  const m = { actions: ["answer"] };
  expect(verifyLines(lines("valid.jsonl"), key)).toEqual({ ok: true, count: 3, problems: [] });
  expect(actProblemsAll(m, parse("valid.jsonl"))).toEqual([]);
  expect(parse("valid.jsonl").map((r) => r.drill?.result)).toEqual([undefined, "pass", "fail"]);
  expect(parse("valid.jsonl")[1]).toMatchObject({ kind: "act", outcome: "blocked", decision: "deny", drill: { mode: "local_stop", probes: { before: "allowed", stopped: "stopped", after: "allowed" }, restored: true } });
  // Signed and chained, but the drill receipt claims it ran: bad_act.
  expect(verifyLines(lines("bad-drill.jsonl"), key).ok).toBe(true);
  const problems = actProblemsAll(m, parse("bad-drill.jsonl"));
  expect(problems.map((p) => p.problem)).toEqual(["bad_act", "unapproved"]); // and a deny that ran is unapproved, as ever
  expect(problems[0]!.detail).toBe("a receipt with drill must have outcome blocked");
});
