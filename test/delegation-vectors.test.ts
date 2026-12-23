// Delegation chain, PR 1: the public vectors in test/vectors/delegation (scripts/make-delegation-vectors.ts, a TEST
// root). manifest.json says for each chain file at which time to check it and which reason code must come out.
import { expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { verifyCert, type AgentCert } from "../src/agentcert";
import { DelegationError, decideChain, parseChain, rootMandate, verifiedRoot, verifyChain, type ChainFile } from "../src/delegation";
import { vectorRootCheck } from "./helpers/delegation-crosscheck";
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
  stage: "parse" | "root" | "verify";
  narrowed?: boolean[];
  note: string;
}
const manifest = vec<{ executor_key_sha256: string; vectors: Entry[] }>("manifest.json");
const policy = vec("policy.json");
const cert = vec<AgentCert>("cert.json");
const codeOf = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return e instanceof DelegationError ? e.code : `other: ${(e as Error).message}`;
  }
  return "no error";
};

test("vectors: the root certificate verifies against the test root, and names the gateway key of the manifest", () => {
  const r = verifyCert(cert, { roots: [text("root.pub.pem")], issuer: vec<IssuerDoc>("issuer.json"), revoked: vec<RevocationList>("revoked-list.json"), log: text("log.jsonl").split("\n").filter(Boolean), domainSerials: [cert.serial], on: "2026-12-23" });
  expect(r.reasons).toEqual([]);
  expect(r.valid).toBe(true);
  expect(r.warnings).toEqual([]); // the revocation list was read and is not stale: verifiedRoot needs that
  expect(keyFingerprint(cert.agent.gateway_key!)).toBe(manifest.executor_key_sha256);
  expect(keyFingerprint(text("gateway.pub.pem"))).toBe(manifest.executor_key_sha256);
});

test("vectors: without the revocation list or the log, or with a stale list, the documents give no root", () => {
  const docs = vectorRootCheck(VEC, cert, "2026-12-23T10:01:00Z");
  expect(verifiedRoot(cert, docs, policy).serial).toBe(cert.serial);
  expect(codeOf(() => verifiedRoot(cert, { ...docs, revoked: undefined as never }, policy))).toBe("delegation_root_invalid");
  expect(codeOf(() => verifiedRoot(cert, { ...docs, log: undefined as never }, policy))).toBe("delegation_root_invalid");
  // verifyCert alone still says valid for these two, with a warning: verifiedRoot does not go by warnings
  expect(verifyCert(cert, { roots: docs.roots, issuer: docs.issuer, revoked: docs.revoked, on: "2026-12-23" }).valid).toBe(true);
  expect(codeOf(() => verifiedRoot(cert, { ...docs, now: new Date("2026-12-30T10:00:00Z") }, policy))).toBe("delegation_root_invalid");
  expect(codeOf(() => verifiedRoot(cert, { ...docs, roots: [text("gateway.pub.pem")] }, policy))).toBe("delegation_root_invalid");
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
    // verifiedRoot checks the certificate of the file itself (test root, issuer document, revocation list, log).
    const fileCert = chain!.root_certificate as unknown as AgentCert;
    const docs = vectorRootCheck(VEC, fileCert, v.now);
    if (v.stage === "root") {
      expect(codeOf(() => verifiedRoot(fileCert, docs, policy))).toBe(v.codes[0]!);
      return;
    }
    const now = new Date(v.now);
    const r = verifyChain(verifiedRoot(fileCert, docs, policy), chain!.links, { now, executorKeySha256: manifest.executor_key_sha256 });
    expect([...new Set<string>(r.problems.map((p) => p.code))].sort()).toEqual(v.codes);
    expect(r.valid).toBe(v.valid);
    expect(r.grants === undefined).toBe(!v.valid);
    const mandate = rootMandate(readFileSync(join(VEC, "mandate.json")));
    if (v.valid) {
      expect(r.links.map((l) => l.narrowed)).toEqual(v.narrowed!);
      expect(r.effective).toEqual(chain!.links[chain!.links.length - 1]!.grant);
      expect(r.grants).toEqual(chain!.links.map((l) => l.grant));
      expect(r.mandate_sha256).toBe(cert.mandate.sha256);
      expect(r.valid_until).toBe(chain!.links.map((l) => l.not_after).sort()[0]!);
      // The chain hangs on the certificate that verified above, byte for byte.
      expect(canonical(chain!.root_certificate)).toBe(canonical(cert));
      // The result is what decideChain takes, with the mandate file of the folder: an action that no link grants is denied by link 1.
      expect(decideChain(mandate, r, { action: "export_data" }, now, { root: "0", links: r.grants!.map(() => "0") })).toMatchObject({ decision: "deny", layer: 1, code: "delegation_denied" });
      // Without the opt-in the same chain is refused.
      expect(verifyChain(verifiedRoot(cert, docs), chain!.links, { now }).problems.map((p) => p.code as string)).toEqual(["delegation_not_allowed"]);
    } else {
      expect(decideChain(mandate, r, { action: "refund" }, now, { root: "0", links: ["0"] })).toMatchObject({ decision: "deny", code: "internal_error" });
    }
  });
}

test("vectors: one changed character in any link of a valid chain makes it invalid", () => {
  for (const v of manifest.vectors.filter((x) => x.valid)) {
    const chain = parseChain(text(v.file));
    const root = verifiedRoot(cert, vectorRootCheck(VEC, cert, v.now), policy);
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
