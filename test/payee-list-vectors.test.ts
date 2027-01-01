// test/vectors/payee-list (scripts/make-payee-list-vectors.ts): fixed payee lists and the expected answers, for other implementations.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash, createPublicKey, verify } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeListSeen, writePin } from "../src/anchor";
import { blocksPath, listPath, listSigPath, listsDir, loadPayeeList, payeeProblem } from "../src/payeelist";
import { addPerson } from "../src/people";
import { ensureKeys } from "../src/receipts";

const DIR = join(import.meta.dir, "vectors", "payee-list");
const json = (f: string) => JSON.parse(readFileSync(join(DIR, f), "utf8"));
interface Case { list: string; sig: string | null; blocks?: string; seen?: { seq: number }; on: string; value: string; rule: string | null }
const { name, cases, list_sha256 } = json("manifest.json") as { name: string; cases: Case[]; list_sha256: string };
let tmp: string;
beforeEach(() => void (tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-payee-vectors-")))));
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

test("each vector gives the rule of the manifest", () => {
  cases.forEach((c, i) => {
    const root = join(tmp, `f${i}`);
    process.env.STET_STATE_DIR = join(tmp, `state${i}`);
    mkdirSync(join(root, ".stet"), { recursive: true });
    ensureKeys(root);
    for (const [who, pem] of Object.entries(json("people.json"))) addPerson(root, who, pem as string);
    writePin(root);
    mkdirSync(listsDir(root));
    copyFileSync(join(DIR, c.list), listPath(root, name));
    if (c.sig) copyFileSync(join(DIR, c.sig), listSigPath(root, name));
    if (c.blocks) copyFileSync(join(DIR, c.blocks), blocksPath(root, name));
    if (c.seen) writeListSeen(root, name, { seq: c.seen.seq, sha256: "0".repeat(64) });
    const list = loadPayeeList(root, name, c.on);
    expect([i, c.value, payeeProblem(c.value, name, new Map([[name, list]]))?.rule ?? null]).toEqual([i, c.value, c.rule]);
  });
  const files = cases.flatMap((c) => [c.list, c.sig, c.blocks]).filter(Boolean);
  expect(new Set(files).size + 2).toBe(readdirSync(DIR).length); // people.json, manifest.json
});

test("the signature, checked without the code of src: sorted keys, no spaces, everything except sig", () => {
  const { sig, ...body } = json("list.sig.json");
  const canon = `{${Object.keys(body).sort().map((k) => `${JSON.stringify(k)}:${JSON.stringify(body[k])}`).join()}}`;
  expect(verify(null, Buffer.from(canon), createPublicKey(json("people.json")[body.signed_by]), Buffer.from(sig, "base64"))).toBe(true);
  const bytes = readFileSync(join(DIR, "list.json"));
  expect([body.list_sha256, list_sha256]).toEqual(Array(2).fill(createHash("sha256").update(bytes).digest("hex")));
});

test("the script writes the same bytes again", () => {
  const r = Bun.spawnSync(["bun", join(import.meta.dir, "..", "scripts", "make-payee-list-vectors.ts"), join(tmp, "again")]);
  expect(r.exitCode).toBe(0);
  expect(readdirSync(join(tmp, "again")).sort()).toEqual(readdirSync(DIR).sort());
  for (const f of readdirSync(DIR)) expect([f, readFileSync(join(tmp, "again", f), "utf8")]).toEqual([f, readFileSync(join(DIR, f), "utf8")]);
});
