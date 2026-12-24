// How old a revocation list may be (F39, F191, F178): kill switch and --strict at next_update + 5 minutes, a plain
// online check at next_update + 24 hours, a list from a file never (it was given on purpose).
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyStrict, verifyDocument, verifyTarget, type AgentVerifyOptions } from "../src/agentverify";
import { verifyCert } from "../src/agentcert";
import { loadIssuer, logHeadOf, signRevocations, type RevocationList } from "../src/issuer";
import { sealWith } from "../src/keys";
import { certStatus } from "../src/killswitch";
import { at, OFFICIAL, useHosts, world } from "./helpers/registry-world";

let tmp: string;
let net: ReturnType<typeof useHosts> | undefined;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-sf-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_CERT", "STET_MANDATE"]) delete process.env[k];
});
afterEach(() => {
  net?.restore();
  net = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const MIN = 60_000;
const HOUR = 60 * MIN;

function setup() {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  net = useHosts({ [OFFICIAL]: w.reg, "wk.test": () => Response.json({ v: 1, type: "stet-agent-list", domain: a.domain, agents: [{ id: a.id, serial: c.serial }] }) });
  const o: AgentVerifyOptions = { roots: w.roots, wellKnown: () => "https://wk.test/x" };
  /** A 48 h list whose next_update was `ms` ago. */
  const due = (ms: number) => {
    w.refresh(at(-2, -ms), 48);
    w.build();
  };
  return { w, a, c, o, due };
}

test("the limits: 5 minutes for the kill switch and --strict, 24 hours for a plain online check", async () => {
  const s = setup();
  for (const [late, strict, plain, warns] of [
    [-HOUR, true, true, false],
    [4 * MIN, true, true, false], // clock skew
    [6 * MIN, false, true, true],
    [24 * HOUR - MIN, false, true, true],
    [24 * HOUR + MIN, false, false, true],
  ] as const) {
    s.due(late);
    rmSync(process.env.STET_STATE_DIR!, { recursive: true, force: true }); // each row is a machine that saw no newer list
    const r = (await verifyTarget(s.c.serial, s.o)).results[0]!;
    expect([late, r.valid, r.reasons]).toEqual([late, plain, plain ? [] : ["status_stale"]]);
    expect([late, [...r.warnings, ...r.details].some((x) => x.startsWith("status_stale"))]).toEqual([late, warns]);
    const st = applyStrict(await verifyTarget(s.c.serial, s.o));
    expect([late, st.valid]).toEqual([late, strict]);
    if (!strict && plain) expect(st.results[0]!.reasons).toEqual(["strict_unchecked"]);
    rmSync(join(s.a.root, ".stet/cache"), { recursive: true, force: true });
    const k = await certStatus(s.a.root, s.w.file(s.c), { roots: s.w.roots });
    expect([late, k.ok]).toEqual([late, strict]);
  }
});

test("a list from a file or offline gives a warning, and --strict fails", async () => {
  const s = setup();
  s.due(40 * 24 * HOUR);
  const files = { issuerFile: join(s.w.reg, ".well-known/stet-issuer.json"), revokedFile: join(s.w.reg, "v1/revoked.json"), logFile: join(s.w.reg, "v1/log.jsonl") };
  for (const o of [{ ...s.o, ...files }, { ...s.o, offline: true, registry: s.w.reg }]) {
    const rep = await verifyTarget(s.w.file(s.c), o);
    expect(rep.results[0]!.reasons).toEqual([]);
    expect(rep.results[0]!.warnings.join()).toContain("status_stale");
    expect(applyStrict(rep).valid).toBe(false);
  }
});

test("--strict also fails for a list without next_update and for one from the future", async () => {
  const s = setup();
  const { sealWith } = await import("../src/keys");
  const { logHeadOf } = await import("../src/issuer");
  s.due(-HOUR);
  const put = (x: object) => writeFileSync(join(s.w.reg, "v1/revoked.json"), JSON.stringify(sealWith(s.w.iss.priv, { v: 1, type: "stet-revocations", key_id: "iss-1", entries: [], log_head: logHeadOf(s.w.log()), ...x })));
  for (const x of [{ updated: at(-0.1) }, { updated: at(0, 10 * MIN), next_update: at(1) }]) {
    put(x);
    const rep = await verifyTarget(s.c.serial, s.o);
    expect(rep.valid).toBe(true);
    expect(applyStrict(rep).results[0]!.reasons).toEqual(["strict_unchecked"]);
  }
});

test("a check of a past day is not stale because of a list from then", async () => {
  const s = setup();
  s.due(30 * 24 * HOUR);
  const r = (await verifyTarget(s.c.serial, { ...s.o, on: at(-32).slice(0, 10) })).results[0]!;
  expect(r.reasons).toEqual([]);
  expect(r.warnings.join()).not.toContain("status_stale");
});

test("the web verifier uses the same rule as the plain check", async () => {
  const s = setup();
  s.due(25 * HOUR);
  mkdirSync(join(tmp, "x"), { recursive: true });
  const rep = await verifyDocument(JSON.parse(JSON.stringify(s.c)), { ...s.o, noFiles: true });
  expect(rep.results[0]!.reasons).toEqual(["status_stale"]);
});

test("G3-010: a list without next_update is out of date 31 days after it was signed, with the same day of grace", async () => {
  const w = world(tmp);
  const c = w.issue(w.op("a"));
  const check = (age: number, grace?: number) => {
    const { next_update: _n, sig: _s, ...body } = signRevocations(w.iss.priv, "iss-1", [], at(-age), 24, logHeadOf(w.log()));
    return verifyCert(c, { roots: w.roots.roots, issuer: loadIssuer(w.state), revoked: sealWith(w.iss.priv, body) as RevocationList, log: w.log(), staleGraceMs: grace });
  };
  const day = 86_400_000;
  expect([check(30, day).reasons, check(31.9, day).reasons, check(32.1, day).reasons]).toEqual([[], [], ["status_stale"]]);
  expect(check(80).reasons).toEqual([]); // files given on purpose: a warning
  expect(check(80).warnings.join()).toContain("status_stale: the revocation list was due");
});
