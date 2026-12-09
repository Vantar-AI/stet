// Review #42 round 2 (R2-3): the size check runs before any base64 decoding.
import { expect, test } from "bun:test";
import { inferenceAttestationShapeProblems } from "../src/inference";

const entry = (evidence: string, adapter = "generic/1") => ({ provider: "org:prov-a.example", adapter, evidence, evidence_sha256: "a".repeat(64) });

test("evidence over the adapter limit is refused by length, not decoded", () => {
  const big = "A".repeat(Math.ceil((64 * 1024) / 3) * 4 + 4);
  const p = inferenceAttestationShapeProblems(entry(big));
  expect(p.some((x) => x.includes("larger than 65536 bytes"))).toBe(true);
  expect(p.some((x) => x.includes("canonical base64"))).toBe(false);
});

test("an unknown adapter falls back to the largest adapter limit", () => {
  const big = "A".repeat(Math.ceil((64 * 1024) / 3) * 4 + 4);
  expect(inferenceAttestationShapeProblems(entry(big, "other/1")).some((x) => x.includes("larger than"))).toBe(true);
});

test("evidence at the limit still gets the normal base64 check", () => {
  const ok = Buffer.alloc(64 * 1024).toString("base64");
  expect(inferenceAttestationShapeProblems(entry(ok)).some((x) => x.includes("larger than") || x.includes("canonical base64"))).toBe(false);
});
