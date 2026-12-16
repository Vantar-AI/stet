// The certificate carries the mandate signature (plan-signed-mandate.md B2). Vectors: test/vectors/mandate-sig
// (scripts/make-mandate-sig-vectors.ts, a TEST root).
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certShapeProblems, mandateSignatureProblem, selfDeclare, verifyCert, type AgentCert, type AgentRequest } from "../src/agentcert";
import type { IssuerDoc, RevocationList } from "../src/issuer";
import { generateEd25519, keyFingerprint, privateKeyFromPem, sealWith } from "../src/keys";
import { signMandate } from "../src/mandatesig";
import { addPerson } from "../src/people";
import { folderPrivateKey, writeReceipt } from "../src/receipts";

const VEC = join(import.meta.dir, "vectors", "mandate-sig");
const text = (f: string) => readFileSync(join(VEC, f), "utf8");
const vec = <T = AgentCert>(f: string): T => JSON.parse(text(f)) as T;
const verify = (cert: AgentCert) =>
  verifyCert(cert, { roots: [text("root.pub.pem")], issuer: vec<IssuerDoc>("issuer.json"), revoked: vec<RevocationList>("revoked-list.json"), log: text("log.jsonl").split("\n").filter(Boolean), domainSerials: [vec("signed.json").serial], on: "2026-12-10" });

let tmp: string;
const prevState = process.env.STET_STATE_DIR;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-cms-"));
  process.env.STET_STATE_DIR = join(tmp, "state");
  process.env.STET_TODAY = "2026-12-01";
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
  if (prevState === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = prevState;
});

test("a certificate with a signed mandate is valid and names the signer and key", () => {
  const r = verify(vec("signed.json"));
  expect(r.valid).toBe(true);
  expect(r.reasons).toEqual([]);
  expect(r.mandate_signature).toEqual({ signed_by: "person:jane@acme.example", signed_at: "2026-11-30T08:00:00Z", key_sha256: keyFingerprint(text("person.pub.pem")) });
  expect(r.warnings.join(" ")).not.toContain("mandate not signed");
  // The signature in the certificate is the same one stet mandate sign wrote next to the mandate file.
  expect(vec<any>("mandate.json.sig.json").sig).toBe(vec("signed.json").mandate.signature!.sig);
});

test("a correctly issued certificate whose mandate signature does not hold is not valid", () => {
  const r = verify(vec("bad-mandate-sig.json"));
  expect(r.valid).toBe(false);
  // The issuer key signed it (no bad_signature); the log holds the hash of the real certificate, so not_in_log too.
  expect(r.reasons).toEqual(["mandate_bad_signature", "not_in_log"]);
  expect(r.mandate_signature).toBeUndefined();
});

test("changing the mandate signature in a certificate breaks both signatures", () => {
  const c = vec("signed.json");
  c.mandate.signature!.key = generateEd25519().publicPem;
  const r = verify(c);
  expect(r.reasons).toContain("bad_signature");
  expect(r.reasons).toContain("mandate_bad_signature");
});

test("shape: unknown fields and a non-UTC time are bad_format", () => {
  const c = vec<any>("signed.json");
  c.mandate.signature.extra = 1;
  c.mandate.signature.signed_at = "2026-11-30";
  const p = certShapeProblems(c).join(" ");
  expect(p).toContain("unknown field mandate.signature.extra");
  expect(p).toContain("signed_at must be an ISO time");
});

test("agent init carries the signature; a broken signature file stops the request; a broken request signature is refused", () => {
  const op = join(tmp, "op");
  require("node:fs").mkdirSync(op);
  const jane = generateEd25519();
  const mandateFile = join(op, "mandate.json");
  writeFileSync(mandateFile, text("mandate.json"));
  writeReceipt(op, { kind: "read", agent: "agent:acme.example/support-bot", tool: "get", facts: [] });
  addPerson(op, "person:jane@acme.example", jane.publicPem);
  const input = { id: "agent:acme.example/support-bot", operator: "Acme Example Inc.", domain: "acme.example", mandateFile };
  expect(buildRequest(op, input).mandate.signature).toBeUndefined(); // not signed yet: the request is as before

  signMandate(op, mandateFile, "person:jane@acme.example", privateKeyFromPem(jane.privatePem));
  const req = buildRequest(op, input);
  expect(mandateSignatureProblem(req.mandate)).toBeUndefined();
  expect(selfDeclare(op, req).mandate.signature?.sig).toBe(req.mandate.signature!.sig);

  // A request whose mandate signature was changed, re-sealed with the folder key, is refused.
  const { sig: _s, ...body } = JSON.parse(JSON.stringify(req)) as AgentRequest & { sig: string };
  body.mandate.signature!.signed_at = "2020-01-01T00:00:00Z";
  const forged = sealWith(folderPrivateKey(op), body) as AgentRequest;
  expect(() => selfDeclare(op, forged)).toThrow("mandate signature does not verify");

  // The mandate edited after signing: agent init stops instead of sending a broken signature.
  writeFileSync(mandateFile, text("mandate.json").replace("250.00", "25000.00"));
  expect(() => buildRequest(op, input)).toThrow("does not hold");
});
