// A real test issuer for the delegation tests: a throwaway root key, an issuing key, a signed mandate, a certificate
// that the issuer signed and logged, a signed revocation list. So a test can go the whole way that a verifier goes
// (documents -> verifiedRoot -> verifyChain -> decideChain) with no stand-in. Everything lives in a temp folder;
// never the real Stet root, never real issuer state.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import { buildRequest, issueIntoState, type AgentCert, type Check } from "./agentcert";
import { delegate, refreshRevocations, revokeCert, statePaths, type IssuerDoc, type RevocationList } from "../../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith, type SigningKey } from "../../src/keys";
import { signMandate } from "../../src/mandatesig";
import { addPerson } from "../../src/people";
import { folderPrivateKey, writeReceipt } from "../../src/receipts";

export interface IssuerDocs {
  roots: string[];
  issuer: IssuerDoc;
  revoked: RevocationList;
  log: string[];
}

export interface IssuerWorld {
  cert: AgentCert;
  mandateBytes: Buffer;
  agent: string;
  buyer: { agent: string; pub: string; priv: SigningKey };
  gatewayPub: string;
  issuingKey: KeyObject;
  /** The registry documents as they are now (read again after revoke or refresh). */
  docs(): IssuerDocs;
  /** The same body with one change, signed by the real issuing key, NOT in the log. */
  reissued(change: (body: any) => void): AgentCert;
  revoke(ts: string): void;
  refresh(ts: string): void;
  cleanup(): void;
}

export const ISSUER_NOW = new Date("2026-12-23T10:01:00Z");
export const ISSUER_AGENT = "agent:acme.example/buyer";
export const ISSUER_MANDATE = {
  v: 1,
  type: "stet-mandate",
  agent: ISSUER_AGENT,
  actions: ["search", "refund", "send_email"],
  limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "100.00", currency: "USD" }],
  human_approval_over: "25.00 USD",
  arg_rules: { send_email: { to: { email_domain: ["acme.example", "*.acme.example"] } } },
  expires: "2027-12-01",
  signed_by: "person:jane@acme.example",
};

export function issuerWorld(over: Record<string, unknown> = {}): IssuerWorld {
  const tmp = mkdtempSync(join(tmpdir(), "stet-delegation-issuer-"));
  const keep = { t: process.env.STET_TEST, d: process.env.STET_TODAY, s: process.env.STET_STATE_DIR };
  const put = (k: string, v: string | undefined) => (v === undefined ? delete process.env[k] : (process.env[k] = v));
  process.env.STET_TEST = "1";
  process.env.STET_TODAY = "2026-12-01";
  process.env.STET_STATE_DIR = join(tmp, "stet-state");
  try {
    const opRoot = join(tmp, "operator");
    const state = join(tmp, "state");
    mkdirSync(opRoot);
    const root = generateEd25519();
    const issuing = generateEd25519();
    const jane = generateEd25519();
    const gateway = generateEd25519();
    const mandateFile = join(opRoot, "mandate.json");
    writeFileSync(mandateFile, JSON.stringify({ ...ISSUER_MANDATE, ...over }, null, 2) + "\n");
    writeReceipt(opRoot, { kind: "read", agent: ISSUER_AGENT, tool: "get", facts: [] }); // creates the folder key
    addPerson(opRoot, "person:jane@acme.example", jane.publicPem);
    signMandate(opRoot, mandateFile, "person:jane@acme.example", privateKeyFromPem(jane.privatePem), new Date("2026-11-30T08:00:00Z"));
    const req = buildRequest(opRoot, { id: ISSUER_AGENT, operator: "Acme Example Inc.", domain: "acme.example", mandateFile, responsible: "person:jane@acme.example", gatewayKey: gateway.publicPem }, "2026-11-30T09:00:00.000Z");
    const issuingKey = privateKeyFromPem(issuing.privatePem) as KeyObject;
    delegate(state, privateKeyFromPem(root.privatePem) as KeyObject, { publicPem: issuing.publicPem, role: "issuing", keyId: "test-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31", name: "TEST issuer, not Stet", ts: "2026-11-01T00:00:00.000Z" });
    const checks = ["entity", "responsible_person", "domain", "key_possession", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const, on: "2026-11-30", by: "auditor:stet" }) as Check);
    checks.find((c) => c.id === "mandate_signed")!.key_sha256 = keyFingerprint(jane.publicPem);
    const cert = issueIntoState(state, req, { level: "verified", checks, priv: issuingKey, issued: "2026-12-01T12:00:00.000Z" });
    refreshRevocations(state, issuingKey, "2026-12-23T09:00:00.000Z");
    const buyer = { agent: ISSUER_AGENT, pub: req.agent.receipt_key, priv: folderPrivateKey(opRoot) };
    const p = statePaths(state);
    return {
      cert,
      mandateBytes: readFileSync(mandateFile),
      agent: ISSUER_AGENT,
      buyer,
      gatewayPub: gateway.publicPem,
      issuingKey,
      docs: () => ({ roots: [root.publicPem], issuer: JSON.parse(readFileSync(p.issuer, "utf8")) as IssuerDoc, revoked: JSON.parse(readFileSync(p.revoked, "utf8")) as RevocationList, log: readFileSync(p.log, "utf8").split("\n").filter(Boolean) }),
      reissued: (change) => {
        const { sig: _s, ...body } = JSON.parse(JSON.stringify(cert)) as AgentCert;
        change(body);
        return sealWith(issuingKey, body) as AgentCert;
      },
      revoke: (ts) => void revokeCert(state, issuingKey, cert.serial, "mandate_breach", ts),
      refresh: (ts) => void refreshRevocations(state, issuingKey, ts),
      cleanup: () => rmSync(tmp, { recursive: true, force: true }),
    };
  } finally {
    put("STET_TEST", keep.t);
    put("STET_TODAY", keep.d);
    put("STET_STATE_DIR", keep.s);
  }
}
