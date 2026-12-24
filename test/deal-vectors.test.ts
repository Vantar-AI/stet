// test/vectors/deal (scripts/make-deal-vectors.ts): fixed v2 deals for other implementations. The bytes that each side
// signs are built here from DEALS.md, not with the code of src/deal.ts.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash, createPublicKey, verify } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { dealSha, verifyDeal, type Deal } from "../src/deal";

const DIR = join(import.meta.dir, "vectors", "deal");
const json = (f: string) => JSON.parse(readFileSync(join(DIR, f), "utf8"));
const { cases, hashes } = json("manifest.json") as { cases: { file: string; certs: string[]; records: string[]; status: string; reasons: string[] }[]; hashes: Record<string, string> };
const today = process.env.STET_TODAY;
let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-deal-vectors-"));
  delete process.env.STET_TODAY;
});
afterEach(() => {
  if (today !== undefined) process.env.STET_TODAY = today;
  rmSync(tmp, { recursive: true, force: true });
});

/** JSON with sorted keys and no spaces. Enough for these files: their keys are plain ASCII. */
const canon = (v: any): string => (Array.isArray(v) ? `[${v.map(canon).join()}]` : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join()}}` : JSON.stringify(v));
const hash = (v: unknown) => createHash("sha256").update(canon(v)).digest("hex");
const good = (cert: any, body: unknown, sig: string) => verify(null, Buffer.from(canon(body)), createPublicKey(cert.agent.receipt_key), Buffer.from(sig, "base64"));

test("each vector gives the status and the reasons of the manifest", () => {
  for (const c of cases) {
    const r = verifyDeal(json(c.file), { certs: c.certs.map(json), records: c.records.map(json) });
    expect([c.file, r.status, r.reasons]).toEqual([c.file, c.status as never, c.reasons as never]);
  }
  expect(new Set(cases.flatMap((c) => [c.file, ...c.certs, ...c.records])).size + 3).toBe(readdirSync(DIR).length); // draft.json, offer.json, manifest.json
});

test("the signed bytes are the ones of DEALS.md", () => {
  const d = json("deal.json");
  const [first, second] = d.parties;
  const { sig: s1, ...f1 } = first;
  const { sig: s2, ...f2 } = second;
  const body = { v: 2, type: "stet-deal", id: d.id, terms: d.terms, to: d.to };
  const offer = { ...body, party: f1 };
  const accept = { ...body, deal_sha256: hash(offer), party: f2 };
  expect([good(json("buyer.cert.json"), offer, s1), good(json("seller.cert.json"), accept, s2), good(json("seller.cert.json"), { ...body, party: f2 }, s2)]).toEqual([true, true, false]);
  const draft = { v: 1, type: "stet-deal-draft", deal: body, party: { role: "buyer", agent: first.agent, cert_sha256: first.cert_sha256 } };
  expect(json("draft.json")).toEqual(draft);
  expect(hashes).toEqual({ draft_sha256: hash(draft), deal_sha256: hash(offer), deal_body_sha256: hash(body), first_signed_sha256: hash(offer), second_signed_sha256: hash(accept), cancel_sha256: hash(json("cancel.json")) });
  expect(first.approval.args_sha256).toBe(hash(draft));
  expect(dealSha(d as Deal)).toBe(hashes.deal_sha256!);
});

test("the schema takes the v2 deals and the offer, and refuses what no signature covers", () => {
  const ok = new Ajv2020({ strict: false }).compile(JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "deal.v2.schema.json"), "utf8")));
  const bad = ["v1-relabelled.json", "to-missing.json", "unsigned-field.json", "v1-deal.json", "v1-certificate-expired-before-acceptance.json"];
  for (const f of new Set(["offer.json", ...cases.map((c) => c.file)])) expect([f, ok(json(f))]).toEqual([f, !bad.includes(f)]);
});

test("the script writes the same bytes again", () => {
  const r = Bun.spawnSync(["bun", join(import.meta.dir, "..", "scripts", "make-deal-vectors.ts"), "--out", join(tmp, "v")], { cwd: tmp, env: { ...process.env } });
  expect(r.exitCode).toBe(0);
  expect(readdirSync(join(tmp, "v")).sort()).toEqual(readdirSync(DIR).sort());
  for (const f of readdirSync(DIR)) expect([f, readFileSync(join(tmp, "v", f), "utf8")]).toEqual([f, readFileSync(join(DIR, f), "utf8")]);
});
