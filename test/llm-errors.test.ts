// llm/errors.md names each code that Stet can answer with. The list comes out of the source, so a new code without a
// line there, or a line for a code that is gone, fails here.
import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { codesInErrors, codesInSource, readLlm, REPO } from "./helpers/llm-docs";

test("each code in the source has a line in errors.md, and each line a code in the source", () => {
  const source = codesInSource();
  const file = codesInErrors();
  expect([...source].filter(([c]) => !file.includes(c)).map(([c, f]) => `${c} (${[...f].join(", ")})`).sort()).toEqual([]);
  expect(file.filter((c) => !source.has(c)).sort()).toEqual([]);
});

test("a code stands in one line only; `superseded` is said of a fact and of a certificate", () => {
  const file = codesInErrors();
  expect(file.filter((c, i) => file.indexOf(c) !== i)).toEqual(["superseded"]);
});

test("the list from the source is not empty by accident", () => {
  const source = codesInSource();
  expect(source.size).toBeGreaterThan(250);
  for (const c of ["mandate_deny", "NEEDS_SIGN", "PERSON_ONLY", "status_rollback", "over_limit", "bad_receipts", "stop_unreadable"]) expect(source.has(c)).toBe(true);
});

test("each message that errors.md quotes is in the source", () => {
  const src = readdirSync(join(REPO, "src")).filter((f) => f.endsWith(".ts")).map((f) => readFileSync(join(REPO, "src", f), "utf8")).join("\n");
  const rows = readLlm("errors.md").split("| Message has |")[1]!.split("\n\n")[0]!.split("\n").slice(2);
  const quoted = rows.map((r) => /^\| `([^`]+)`/.exec(r)?.[1] ?? r);
  expect(quoted.length).toBeGreaterThan(10);
  expect(quoted.filter((q) => !src.includes(q))).toEqual([]);
});

test("each line says who: you, a person, the other side or the issuer", () => {
  const rows = readLlm("errors.md").split("\n").filter((l) => /^\| `/.test(l));
  expect(rows.filter((r) => !/(?:You|Person|Other side|Issuer)[^|]* \|$/.test(r))).toEqual([]);
});
