// Review R-001 (0.20 pre-release): the shipped JSON schemas must accept every artefact the code writes, not only
// list the same field names. Full JSON Schema 2020-12 validation of the vectors with ajv.
import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { delegate } from "../src/issuer";
import { newId, signPageRequest, type PageAction } from "../src/page";
import { generateEd25519, privateKeyFromPem } from "../src/keys";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";

const SCHEMA = join(import.meta.dir, "..", "schema");
const ajv = new Ajv2020({ strict: false, allErrors: true });
const validator = (n: string) => ajv.compile(JSON.parse(readFileSync(join(SCHEMA, n), "utf8")));
const cert = validator("agent-cert.v1.schema.json");
const issuer = validator("issuer.v1.schema.json");
const logEntry = validator("log-entry.v1.schema.json");
const receipt = validator("receipt.v1.schema.json");
const json = (p: string) => JSON.parse(readFileSync(p, "utf8"));
const ok = (v: ReturnType<typeof validator>, doc: unknown, what: string) => {
  const r = v(doc);
  if (!r) throw new Error(`${what}: ${ajv.errorsText(v.errors)}`);
  expect(r).toBe(true);
};

test("certificate vectors with a mandate signature and key_sha256 pass the certificate schema", () => {
  const dir = join(import.meta.dir, "vectors", "mandate-sig");
  for (const f of ["signed.json", "bad-mandate-sig.json"]) ok(cert, json(join(dir, f)), f);
  ok(issuer, json(join(dir, "issuer.json")), "mandate-sig/issuer.json");
  for (const l of readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter(Boolean)) ok(logEntry, JSON.parse(l), "mandate-sig log line");
});

test("the main certificate vectors pass the certificate schema", () => {
  const dir = join(import.meta.dir, "vectors", "agent-cert");
  ok(cert, json(join(dir, "valid.json")), "agent-cert/valid.json");
});

test("an issuer document with a status key passes the issuer schema", () => {
  const tmp = mkdtempSync(join(tmpdir(), "stet-schema-"));
  try {
    const root = privateKeyFromPem(generateEd25519().privatePem);
    delegate(tmp, root, { publicPem: generateEd25519().publicPem, role: "issuing", keyId: "issuing-1", validUntil: "2099-12-31" });
    delegate(tmp, root, { publicPem: generateEd25519().publicPem, role: "status", keyId: "status-1", validUntil: "2099-12-31" });
    ok(issuer, json(join(tmp, "issuer.json")), "issuer with status key");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("the schema still rejects an unknown field in mandate.signature and a bad key_sha256", () => {
  const c = json(join(import.meta.dir, "vectors", "mandate-sig", "signed.json"));
  expect(cert({ ...c, mandate: { ...c.mandate, signature: { ...c.mandate.signature, extra: 1 } } })).toBe(false);
  expect(cert({ ...c, checks: c.checks.map((x: { id: string }) => (x.id === "mandate_signed" ? { ...x, key_sha256: "XYZ" } : x)) })).toBe(false);
});

// Review Q-001 (0.21): `status` is a top-level receipt member; the schema must accept it and keep refusing junk.
test("a gateway act receipt with status passes the receipt schema; a bad status does not", () => {
  const dir = join(import.meta.dir, "vectors", "receipts", "gateway");
  const file = readdirSync(dir).find((f) => f.endsWith(".jsonl"))!;
  const act = readFileSync(join(dir, file), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).find((r) => r.kind === "act");
  ok(receipt, act, "gateway act receipt");
  const status = { source: "registry", fetched_at: "2026-12-17T03:40:00.000Z", list_key: "stet-issuing-2026-1", list_updated: "2026-12-17T02:00:05.525Z", list_sha256: "a".repeat(64) };
  ok(receipt, { ...act, status }, "act receipt with status");
  expect(receipt({ ...act, status: { ...status, extra: 1 } })).toBe(false);
  expect(receipt({ ...act, status: { ...status, source: "peer" } })).toBe(false);
});

// 0.31: why a call was stopped. The schema accepts what the gateway writes, and no text in place of a code.
test("receipts with reason_code, approvals_rejected and an approval with a reason pass the receipt schema", () => {
  const lines = (f: string) => readFileSync(join(import.meta.dir, "vectors", "receipts", "reason", f), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  for (const r of lines("chain.jsonl")) ok(receipt, r, r.reason_rule);
  expect(receipt(lines("bad-reason.jsonl").at(-1))).toBe(false);
  const r = lines("chain.jsonl")[1];
  const x = r.approvals_rejected[0];
  for (const list of [[], [{ ...x, note: "x" }], [{ ...x, codes: ["a text"] }], [{ ...x, approver: "jane" }], Array(9).fill(x)]) expect(receipt({ ...r, approvals_rejected: list })).toBe(false);
});

// The requests of `stet page` (PAGES.md).
test("page requests pass their schema, and a changed shape does not", () => {
  const v = validator("page-request.v1.schema.json");
  const key = privateKeyFromPem(generateEd25519().privatePem);
  const make = (d: PageAction, body: object) => signPageRequest(key, { site: "https://pages.example", agent: "agent:acme.example/bot", do: d, body: body as never });
  const id = newId();
  for (const [d, body] of [["withdraw", {}], ["links", {}], ["search", { on: true }], ["unshare", { id }], ["share", { id, until: "2026-12-31", sealed: "AAAA", proof_sha256: "0".repeat(64) }]] as [PageAction, object][]) {
    ok(v, make(d, body), d);
    expect(v({ ...make(d, body), extra: 1 })).toBe(false);
    expect(v({ ...make(d, body), body: { ...body, extra: 1 } })).toBe(false);
  }
});
