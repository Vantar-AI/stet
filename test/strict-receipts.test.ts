// 0.31.1: a signed text that two readers can read in two ways is not accepted.
import { expect, test } from "bun:test";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { signWith } from "../src/keys";
import { verifyText } from "../src/browser/verify";
import { checkReceipts } from "../src/agentcert";
import { buildAuditReport } from "../src/audit";
import { verifyLog } from "../src/issuer";
import { loadStatements } from "../src/evidence";
import { parseJson } from "../src/registry";
import { receiptFromText } from "../src/compare";
import { mandateSigStatus } from "../src/mandatesig";
import { verifyProof } from "../src/proofs";
import { RECEIPT_FIELDS, verifyLines } from "../src/receipts";
import { ambiguous, parseSigned } from "../src/strict-json";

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
  expect(p[0]!.detail).toBe(`line ${lines.length} has a key twice: readers can see different values in it`);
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
  expect(ambiguous('{"2":1,"1":2}', JSON.parse('{"2":1,"1":2}'))).toBeUndefined(); // stringify sorts these
});

test("a line that is nested deep, or a number with too many digits, is refused fast", () => {
  const deep = `{"v":1,"x":${"[".repeat(50_000)}${"]".repeat(50_000)}}`;
  const t = performance.now();
  expect(codes(Array(20).fill(deep))).toContain("bad_json");
  expect(performance.now() - t).toBeLessThan(5000);
  for (const [n, ok] of [["0.99999999999999999999", false], ["1e999", false], ["9007199254740993", false], ["1.0", true], ["1e2", true], ["-0.50", true], ["0.1", true], ["0.30000000000000004", true], ["1E+3", true], ["0", true], ["0.0", true]] as const) {
    const text = `{"a": ${n}, "b": "1e999 \\" 0.99999999999999999999"}`;
    expect([n, ambiguous(text, JSON.parse(text)) === undefined]).toEqual([n, ok]);
  }
});

const twice = (t: string, key: string, v: string) => `{${JSON.stringify(key)}:${v},${t.trim().slice(1)}`;

test("a line of the registry log with a key twice is refused", () => {
  const read = (f: string) => JSON.parse(text(`agent-cert/${f}`));
  const log = text("agent-cert/log.jsonl").trim().split("\n");
  const roots = [text("agent-cert/root.pub.pem")];
  const bad = [...log.slice(0, -1), twice(log.at(-1)!, "event", '"revoke"')];
  expect(verifyLog(log, read("issuer.json"), roots).problems.map((p) => p.problem)).not.toContain("bad_json");
  expect(verifyLog(bad, read("issuer.json"), roots).problems.map((p) => p.problem)).toContain("bad_json");
  expect(() => parseSigned(twice('{"a":1}', "a", "2"))).toThrow("has a key twice");
  expect(() => parseSigned("{")).toThrow(SyntaxError);
});

test("the audit report names a field that this version does not know", () => {
  const s = sign({ ...body(), from_2030: "x" });
  const day = String(body().ts).slice(0, 10);
  const r = buildAuditReport({ source: "t", lines: [s.line], publicPem: s.pem, from: day, to: day });
  expect(JSON.stringify(r).split("unknown_fields:").length).toBe(2);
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

test("a proof, a receipt to compare and a mandate signature with a key twice are refused", () => {
  const s = sign(body());
  expect(receiptFromText(s.line).id).toBe(String(body().id));
  expect(() => receiptFromText(twice(s.line, "amount", '"1.00"'))).toThrow("has a key twice");
  expect(verifyProof({ type: "stet-receipt-proof", v: 1, receipt: twice(s.line, "amount", '"1.00"'), path: [] } as never, s.pem).problems.join()).toContain("has a key twice");
  const dir = mkdtempSync(join(tmpdir(), "stet-twice-"));
  const m = join(dir, "mandate.json");
  writeFileSync(m, text("mandate-sig/mandate.json"));
  const sig = text("mandate-sig/mandate.json.sig.json");
  const status = (t: string) => (writeFileSync(`${m}.sig.json`, t), mandateSigStatus(dir, m, text("mandate-sig/person.pub.pem")));
  expect(status(sig).status).toBe("signed");
  expect(status(twice(sig, "signed_by", '"person:bob@evil.example"'))).toMatchObject({ status: "bad", why: expect.stringContaining("has a key twice") });
});

test("a very long number or a very long text costs no time and does not throw (review R2-001 to R2-003)", () => {
  const last = lines.at(-1)!;
  const slow = [`0.1${"0".repeat(2_000_000)}1`, `1e-${"9".repeat(400_000)}`, `1e${"9".repeat(400_000)}`, `-${"1".repeat(1_000_000)}`];
  const t = performance.now();
  for (const n of slow) {
    expect(codes(withLast(`{"x":${n},${last.slice(1)}`))).toContain("bad_json");
    expect(() => parseSigned(`{ "x": ${n} }`)).toThrow("different ways");
  }
  // Also where the text is not as JSON.stringify writes it, and with quotes and backslashes in it.
  const long = { a: `${"x".repeat(12_000_000)}\\" 1.10 \\`, b: [-0.5, 1e21, 7] };
  expect(parseSigned(JSON.stringify(long, null, 1))).toEqual(long);
  expect(performance.now() - t).toBeLessThan(5_000);
  // At the limit: a double at its longest, and a number of 64 characters that is the same as a short one.
  for (const n of ["-2.2250738585072014e-308", `1.${"0".repeat(62)}`, "1E+2", "-0.0"]) expect(() => parseSigned(`[ ${n} ]`)).not.toThrow();
  for (const n of [`1.${"0".repeat(63)}`, "119.99999999999999999999", "1e999"]) expect(() => parseSigned(`[ ${n} ]`)).toThrow("different ways");
});
