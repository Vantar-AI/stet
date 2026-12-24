// F108: at the kill switch a self-declared certificate counts only when the operator said so (--allow-self-declared).
// Else whoever writes the certificate file could swap a revoked Stet certificate for one of the agent's own making.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { selfDeclare } from "../src/agentcert";
import { Gateway } from "../src/gateway";
import { certStatus } from "../src/killswitch";
import { OFFICIAL, useHosts, world } from "./helpers/registry-world";

let tmp: string;
let net: ReturnType<typeof useHosts> | undefined;
const keep = { ...process.env };
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-sd-")));
  process.env.STET_TEST = "1";
  process.env.STET_STATE_DIR = join(tmp, "local-state");
  for (const k of ["STET_TODAY", "STET_REGISTRY", "STET_TRUST_ROOTS", "STET_CERT", "STET_MANDATE", "STET_STOP"]) delete process.env[k];
});
afterEach(() => {
  net?.restore();
  net = undefined;
  process.env = { ...keep };
  rmSync(tmp, { recursive: true, force: true });
});
const CLI = join(import.meta.dir, "..", "src", "cli.ts");

test("F108: a file swapped for a self-declared certificate does not undo a revocation", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const c = w.issue(a);
  w.revoke(c.serial);
  w.refresh();
  w.build();
  net = useHosts({ [OFFICIAL]: w.reg });
  const f = w.file(c);
  expect((await certStatus(a.root, f, { roots: w.roots })).reasons).toEqual(["revoked"]);
  writeFileSync(f, JSON.stringify(selfDeclare(a.root, a.req())));
  const s = await certStatus(a.root, f, { roots: w.roots });
  expect([s.ok, s.reasons]).toEqual([false, ["self_declared"]]);
  expect(s.why).not.toContain("--allow"); // how to change it is for the operator, not for the agent
  expect(s.operator_hint).toContain("--allow-self-declared");
  expect((await certStatus(a.root, f, { roots: w.roots, allowSelfDeclared: true })).ok).toBe(true);
  // With the flag every other check of it stays: here the key of another folder.
  expect((await certStatus(w.op("b").root, f, { roots: w.roots, allowSelfDeclared: true })).reasons).toEqual(["cert_mismatch"]);
});

test("act check and the gateway: the message names the flag, and the flag works", async () => {
  const w = world(tmp);
  const a = w.op("a");
  const f = w.file(selfDeclare(a.root, a.req()));
  const run = (...x: string[]) => {
    const p = Bun.spawnSync(["bun", CLI, "act", "check", "--root", a.root, "--action", "answer", "--mandate", a.mandate, "--json", ...x], { env: { ...process.env } as Record<string, string> });
    return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
  };
  const no = run("--cert", f);
  expect(no.code).toBe(3);
  expect(no.err).toContain("add --allow-self-declared");
  expect(no.out).not.toContain("--allow-self-declared");
  expect(run("--cert", f, "--allow-self-declared").code).toBe(0);
  expect(run("--cert", f, "--allow-self-declared", "yes").code).toBe(2);
  process.env.STET_CERT = f; // a hook sets both in the environment
  expect(run().code).toBe(3);
  process.env.STET_ALLOW_SELF_DECLARED = "1";
  expect(run().code).toBe(0);
  delete process.env.STET_ALLOW_SELF_DECLARED;
  // The gateway starts, as with every certificate that is not good, and says at start why each call will be denied.
  const start = async (allowSelfDeclared?: boolean) => {
    const lines: string[] = [];
    await Gateway.open({ root: a.root, mandateFile: a.mandate, cert: f, status: { roots: w.roots, allowSelfDeclared }, log: (l) => void lines.push(l) });
    return lines.join("\n");
  };
  const log = await start();
  expect(log).toContain("every call will be denied until this is fixed: the certificate is self-declared");
  expect(log).toContain("add --allow-self-declared");
  expect(await start(true)).not.toContain("self-declared");
}, 30_000);
