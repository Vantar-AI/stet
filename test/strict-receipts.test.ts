// 0.31.1: a signed text that two readers can read in two ways is not accepted.
import { expect, test } from "bun:test";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { signWith } from "../src/keys";
import { verifyText } from "../src/browser/verify";
import { checkReceipts } from "../src/agentcert";
import { loadStatements } from "../src/evidence";
import { parseJson } from "../src/registry";
import { RECEIPT_FIELDS, verifyLines } from "../src/receipts";
import { hasKeyTwice } from "../src/strict-json";

const V = join(import.meta.dir, "vectors");
const text = (f: string) => readFileSync(join(V, f), "utf8");
const lines = text("receipts/sums/valid.jsonl").trim().split("\n");
const pem = text("receipts/sums/valid.public.pem");
const withLast = (l: string) => [...lines.slice(0, -1), l];
const codes = (ls: string[], key = pem) => verifyLines(ls, key).problems.map((p) => p.problem);

test("a false value before the signed one in the last line is bad_json", () => {
  const last = lines.at(-1)!;
  expect(codes(lines)).toEqual([]);
  for (const key of ['"amount"', '"\\u0061mount"']) {
    const bad = `{${key}:"1.00",${last.slice(1)}`;
    expect(JSON.parse(bad).amount).toBe("800.00"); // Stet reads the signed one
    expect(codes(withLast(bad))).toEqual(["bad_json"]);
  }
  expect(codes(text("receipts/key-twice.jsonl").trim().split("\n"), text("receipts/public.pem"))).toEqual(["bad_json"]);
  // Deeper in the receipt too, and the detail never repeats the text.
  const deep = last.replace('"sum_keys":{', '"sum_keys":{"iban":"x",');
  expect(deep).not.toBe(last);
  const p = verifyLines(withLast(deep), pem).problems;
  expect(p.map((x) => x.problem)).toEqual(["bad_json"]);
  expect(p[0]!.detail).toBe(`line ${lines.length} has a key twice: readers can see different values`);
});

test("stet agent verify --receipts refuses it as well", () => {
  const cert = JSON.parse(text("agent-cert/valid.json"));
  const ls = text("agent-cert/receipts.jsonl").trim().split("\n");
  const bad = [...ls.slice(0, -1), `{"tool":"x",${ls.at(-1)!.slice(1)}`];
  expect(checkReceipts(cert, ls).problems.map((p) => p.problem)).not.toContain("bad_json");
  expect(checkReceipts(cert, bad).problems.map((p) => p.problem)).toContain("bad_json");
});

const sign = (body: Record<string, unknown>) => {
  const k = generateKeyPairSync("ed25519");
  return { line: JSON.stringify({ ...body, sig: signWith(k.privateKey, body) }), pem: k.publicKey.export({ type: "spki", format: "pem" }) as string };
};
const body = () => {
  const { sig: _s, ...b } = JSON.parse(lines[0]!) as Record<string, unknown>;
  return b;
};

test("a signed receipt of another version, or with no version, is bad_version", () => {
  for (const v of [2, "1", undefined]) {
    const { v: _v, ...b } = body();
    const s = sign(v === undefined ? b : { v, ...b });
    expect(codes([s.line], s.pem)).toEqual(["bad_version"]);
  }
});

test("a field of a newer Stet is a warning, not a problem", () => {
  const s = sign({ ...body(), from_2030: "x" });
  const r = verifyLines([s.line], s.pem);
  expect(r.ok).toBe(true);
  expect(r.warnings?.length).toBe(1);
  expect(r.warnings![0]).toStartWith("unknown_fields: 1 receipt(s)");
  const plain = sign(body());
  expect(verifyLines([plain.line], plain.pem).warnings).toBeUndefined();
});

test("the known fields are those of the schema", () => {
  const schema = JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "receipt.v1.schema.json"), "utf8"));
  expect([...RECEIPT_FIELDS].sort()).toEqual(Object.keys(schema.properties).sort());
});

test("other spacing is no second key", () => {
  const spaced = JSON.stringify(JSON.parse(lines[0]!), null, 1).replace(/\n/g, "");
  expect(codes([spaced])).toEqual([]);
  expect(hasKeyTwice('{"2":1,"1":2}', JSON.parse('{"2":1,"1":2}'))).toBe(false); // stringify sorts these
  const deep = "[".repeat(50_000) + "]".repeat(50_000);
  let v: unknown;
  try {
    v = JSON.parse(deep);
  } catch {
    return;
  }
  expect(hasKeyTwice(deep, v)).toBe(false);
});

test("certificates and tester statements with a key twice are refused", async () => {
  const cert = text("agent-cert/valid.json").trim();
  const bad = `{"agent":{"id":"agent:evil.example/x"},${cert.slice(1)}`;
  expect(() => parseJson(bad, "the file")).toThrow("the file has a key twice");
  expect(() => parseJson(cert, "the file")).not.toThrow();
  await expect(verifyText(bad)).rejects.toThrow("has a key twice");
  const dir = mkdtempSync(join(tmpdir(), "stet-twice-"));
  const st = text("evidence/statement.json").trim();
  writeFileSync(join(dir, "a.json"), st);
  expect(loadStatements(dir).size).toBe(1);
  writeFileSync(join(dir, "a.json"), `{"kind":"x",${st.slice(1)}`);
  expect(loadStatements(dir).size).toBe(0);
});
