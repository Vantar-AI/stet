// Delegation chain, PR 1: the public vectors in test/vectors/delegation (scripts/make-delegation-vectors.ts, a TEST
// root). manifest.json says for each chain file at which time to check it and which reason code must come out.
import { expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { verifyCert, type AgentCert } from "../src/agentcert";
import { DelegationError, parseChain, rootFromCert, verifyChain, type ChainFile } from "../src/delegation";
import type { IssuerDoc, RevocationList } from "../src/issuer";
import { canonical, keyFingerprint } from "../src/keys";

const VEC = join(import.meta.dir, "vectors", "delegation");
const text = (name: string) => readFileSync(join(VEC, name), "utf8");
const vec = <T = unknown>(name: string) => JSON.parse(text(name)) as T;

interface Entry {
  file: string;
  now: string;
  valid: boolean;
  codes: string[];
  stage: "parse" | "verify";
  narrowed?: boolean[];
  note: string;
}
const manifest = vec<{ executor_key_sha256: string; vectors: Entry[] }>("manifest.json");
const policy = vec("policy.json");
const cert = vec<AgentCert>("cert.json");

test("vectors: the root certificate verifies against the test root, and names the gateway key of the manifest", () => {
  const r = verifyCert(cert, { roots: [text("root.pub.pem")], issuer: vec<IssuerDoc>("issuer.json"), revoked: vec<RevocationList>("revoked-list.json"), log: text("log.jsonl").split("\n").filter(Boolean), domainSerials: [cert.serial], on: "2026-12-23" });
  expect(r.reasons).toEqual([]);
  expect(r.valid).toBe(true);
  expect(keyFingerprint(cert.agent.gateway_key!)).toBe(manifest.executor_key_sha256);
  expect(keyFingerprint(text("gateway.pub.pem"))).toBe(manifest.executor_key_sha256);
});

test("vectors: every file of the folder is in the manifest, and no private key is in the folder", () => {
  const listed = new Set(manifest.vectors.map((v) => v.file));
  const fixed = ["manifest.json", "policy.json", "cert.json", "issuer.json", "revoked-list.json", "mandate.json", "log.jsonl", "root.pub.pem", "gateway.pub.pem"];
  for (const f of readdirSync(VEC)) {
    expect([f, listed.has(f) || fixed.includes(f)]).toEqual([f, true]);
    expect([f, text(f).includes("PRIVATE")]).toEqual([f, false]);
  }
  expect(manifest.vectors.filter((v) => v.valid).length).toBeGreaterThanOrEqual(5);
  expect(manifest.vectors.filter((v) => !v.valid).length).toBeGreaterThanOrEqual(25);
});

for (const v of manifest.vectors) {
  test(`vector ${v.file}: ${v.valid ? "valid" : v.codes.join(", ")}`, () => {
    let chain: ChainFile | undefined;
    let parseCode: string | undefined;
    try {
      chain = parseChain(text(v.file));
    } catch (e) {
      if (!(e instanceof DelegationError)) throw e;
      parseCode = e.code;
    }
    if (v.stage === "parse") {
      expect(v.valid).toBe(false);
      expect(parseCode).toBe(v.codes[0]);
      return;
    }
    expect(parseCode).toBeUndefined();
    const r = verifyChain(rootFromCert(chain!.root_certificate as unknown as AgentCert, policy), chain!.links, { now: new Date(v.now), executorKeySha256: manifest.executor_key_sha256 });
    expect([...new Set<string>(r.problems.map((p) => p.code))].sort()).toEqual(v.codes);
    expect(r.valid).toBe(v.valid);
    if (v.valid) {
      expect(r.links.map((l) => l.narrowed)).toEqual(v.narrowed!);
      expect(r.effective).toEqual(chain!.links[chain!.links.length - 1]!.grant);
      // The chain hangs on the certificate that verified above, byte for byte.
      expect(canonical(chain!.root_certificate)).toBe(canonical(cert));
      // Without the opt-in the same chain is refused.
      expect(verifyChain(rootFromCert(cert), chain!.links, { now: new Date(v.now) }).problems.map((p) => p.code as string)).toEqual(["delegation_not_allowed"]);
    }
  });
}

test("vectors: one changed character in any link of a valid chain makes it invalid", () => {
  for (const v of manifest.vectors.filter((x) => x.valid)) {
    const chain = parseChain(text(v.file));
    const root = rootFromCert(cert, policy);
    for (let i = 0; i < chain.links.length; i++) {
      const fields: ((l: any) => void)[] = [(l) => (l.id = l.id.replace(/^./, (c: string) => (c === "0" ? "1" : "0"))), (l) => (l.grant.actions = [...l.grant.actions, "search"]), (l) => (l.not_after = "2026-12-23T11:00:01Z"), (l) => (l.max_depth = l.max_depth === 0 ? 1 : 0), (l) => (l.audience.executor_key_sha256 = "0".repeat(64)), (l) => (l.delegate.agent = `${l.delegate.agent}x`)];
      for (const change of fields) {
        const links = JSON.parse(JSON.stringify(chain.links));
        change(links[i]);
        expect(verifyChain(root, links, { now: new Date(v.now) }).valid).toBe(false);
      }
    }
  }
});
