// Delegation chain, PR 1: the key-form checks and the public vectors as one function with a plain JSON result.
// test/delegation-node.test.ts runs it under Bun and, bundled, under Node: verifiers run on Node, and the two read
// some key encodings differently (a compressed P-256 point), so both must give the same answers.
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { AgentCert } from "../../src/agentcert";
import { DelegationError, linkShapeProblems, parseChain, verifiedRoot, verifyChain, type ChainRoot, type RootCheck, type VerifiedRoot } from "../../src/delegation";
import { markRoot } from "../../src/delegation-internal";
import type { IssuerDoc, RevocationList } from "../../src/issuer";
import { keyFingerprint, sha } from "../../src/keys";

export interface CrossCheck {
  keys: Record<string, string[]>; // key form -> the reason codes of a chain whose root or link holds that form
  vectors: Record<string, string[]>; // file -> sorted reason codes (empty: valid)
}

const pemOf = (der: Buffer) => `-----BEGIN PUBLIC KEY-----\n${der.toString("base64").replace(/(.{64})/g, "$1\n").trimEnd()}\n-----END PUBLIC KEY-----\n`;

/** The same P-256 key as SPKI with a compressed point (02 or 03 and X): valid, but not the one normal form. */
export function compressedP256(pem: string): string {
  const der = createPublicKey(pem).export({ format: "der", type: "spki" }) as Buffer;
  const point = Buffer.concat([Buffer.from([0x02 + (der[90]! & 1)]), der.subarray(27, 59)]);
  return pemOf(Buffer.concat([Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex"), point]));
}

/** The documents a verifier holds for the certificate check, from the vector folder (a TEST root), and the time. */
export function vectorRootCheck(dir: string, cert: AgentCert, now: string): RootCheck {
  const text = (name: string) => readFileSync(join(dir, name), "utf8");
  return {
    roots: [text("root.pub.pem")],
    issuer: JSON.parse(text("issuer.json")) as IssuerDoc,
    revoked: JSON.parse(text("revoked-list.json")) as RevocationList,
    log: text("log.jsonl").split("\n").filter(Boolean),
    domainSerials: [cert.serial],
    now: new Date(now),
  };
}

/** One vector file from the bytes to the reason codes, the way a verifier goes: parse, certificate check, chain check. */
export function vectorCodes(dir: string, file: string, now: string, policy: unknown, executorKeySha256: string): string[] {
  try {
    const chain = parseChain(readFileSync(join(dir, file), "utf8"));
    const cert = chain.root_certificate as unknown as AgentCert;
    const root = verifiedRoot(cert, vectorRootCheck(dir, cert, now), policy);
    return [...new Set<string>(verifyChain(root, chain.links, { now: new Date(now), executorKeySha256 }).problems.map((p) => p.code))].sort();
  } catch (e) {
    if (!(e instanceof DelegationError)) throw e;
    return [e.code];
  }
}

export function crossCheck(dir: string): CrossCheck {
  const ec = () => generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "pem", type: "spki" }) as string;
  const ed = () => generateKeyPairSync("ed25519").publicKey.export({ format: "pem", type: "spki" }) as string;
  const receipt = ec();
  const gateway = ec();
  // A root view built by hand (no certificate check): the marks module is for src/delegation.ts and the tests only.
  const view = (over: Partial<ChainRoot>): VerifiedRoot =>
    markRoot<ChainRoot>({
      serial: "sac_2026_000123",
      cert_sha256: sha("c"),
      mandate_sha256: sha("m"),
      agent: "agent:acme.com/buyer",
      operator_domain: "acme.com",
      receipt_key: receipt,
      gateway_key: gateway,
      not_before: "2026-12-01",
      expires: "2027-03-01",
      summary: { actions: ["search"] },
      policy: { max_depth: 1, max_ttl: "1h" },
      checked_at: "2026-12-23T10:01:00.000Z",
      ...over,
    }) as VerifiedRoot;
  // A link of the right shape (its signature is not reached: the root view is checked first, the shape before).
  const link = (key: string) => ({
    v: 1,
    type: "stet-delegation",
    id: "ab".repeat(16),
    root: { serial: "sac_2026_000123", cert_sha256: sha("c"), mandate_sha256: sha("m") },
    depth: 1,
    delegator: { agent: "agent:acme.com/buyer", key_sha256: keyFingerprint(receipt) },
    delegate: { agent: "agent:acme.com/buyer.s1", key },
    audience: { executor_key_sha256: keyFingerprint(gateway) },
    issued_at: "2026-12-23T10:00:00Z",
    not_before: "2026-12-23T10:00:00Z",
    not_after: "2026-12-23T10:30:00Z",
    max_depth: 0,
    grant: { actions: ["search"] },
    sig: Buffer.alloc(64).toString("base64"),
  });
  const now = { now: new Date("2026-12-23T10:01:00Z") };
  const codes = (root: VerifiedRoot, key: string) => [...new Set<string>(verifyChain(root, [link(key)], now).problems.map((p) => p.code))].sort();
  const normal = ed();
  const keys: Record<string, string[]> = {
    // the normal forms pass the shape and the root view: the chain then stops at the made-up signature
    "normal keys": codes(view({}), normal),
    "delegate.key normal P-256": codes(view({}), ec()),
    "delegate.key compressed P-256": [...new Set(linkShapeProblems(link(compressedP256(ec()))).map((p) => (p.includes("delegate.key") ? "delegate.key" : p)))],
    "delegate.key without final newline": [...new Set(linkShapeProblems(link(normal.trimEnd())).map((p) => (p.includes("delegate.key") ? "delegate.key" : p)))],
    "receipt_key compressed P-256": codes(view({ receipt_key: compressedP256(receipt) }), normal),
    "gateway_key compressed P-256": codes(view({ gateway_key: compressedP256(gateway) }), normal),
    "gateway_key is the receipt key, compressed": codes(view({ gateway_key: compressedP256(receipt) }), normal),
    "receipt_key without final newline": codes(view({ receipt_key: receipt.trimEnd() }), normal),
  };
  const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { executor_key_sha256: string; vectors: { file: string; now: string }[] };
  const policy = JSON.parse(readFileSync(join(dir, "policy.json"), "utf8")) as unknown;
  const vectors: Record<string, string[]> = {};
  for (const v of manifest.vectors) vectors[v.file] = vectorCodes(dir, v.file, v.now, policy, manifest.executor_key_sha256);
  return { keys, vectors };
}

// Bundled for Node by the test: `node crosscheck.mjs --delegation-crosscheck <vector folder>` prints the result.
const flag = process.argv.indexOf("--delegation-crosscheck");
if (flag > 0) console.log(JSON.stringify(crossCheck(process.argv[flag + 1]!)));
