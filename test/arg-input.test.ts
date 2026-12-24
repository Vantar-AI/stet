// Group 4, part J: an argument named __proto__, a domain with more than a domain in it, an encoded word as an address.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decide, loadMandate } from "../src/act";
import { emailProblem, normDomain, parseArgRules } from "../src/argrules";
import { moneyArg, ruleArgs } from "../src/gateway";

let tmp: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-arg-"));
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

test("__proto__ is an argument like every other one: without a rule it is a deny", () => {
  const f = join(tmp, "m.json");
  writeFileSync(f, JSON.stringify({ v: 1, type: "stet-mandate", agent: "agent:acme.com/bot", actions: ["mail"], arg_rules: { mail: { to: { email_domain: ["ok.com"] } } }, signed_by: "person:j@acme.com" }));
  const m = loadMandate(f).doc;
  for (const entry of [undefined, { action: "mail", arg_names: { to: "recipient" } }]) {
    const args = JSON.parse(`{"${entry ? "recipient" : "to"}":"a@ok.com","__proto__":{"to":"x@evil.com"}}`);
    const r = ruleArgs(entry as never, args) as { args: Record<string, unknown> };
    expect(Object.keys(r.args).sort()).toEqual(["__proto__", "to"]);
    const d = decide(m, { action: "mail", args: r.args });
    expect(d.decision).toBe("deny");
    expect(d.why).toContain("__proto__");
  }
  // a hidden copy never supplies the value of a missing argument
  const r = ruleArgs(undefined, JSON.parse('{"__proto__":{"to":"a@ok.com"}}')) as { args: Record<string, unknown> };
  expect(decide(m, { action: "mail", args: r.args }).decision).toBe("deny");
  expect(moneyArg(JSON.parse('{"x":{"__proto__":{"amount":5}}}'))).toBe("x.__proto__.amount");
});

const more = [..."/?#\\@:%\t\n\r !&*+,;<=>^`{|}~_\"'()[]$\0\x7f"];
test("a domain with any other ASCII character than letters, digits, dot and hyphen is no domain (Bun)", () => {
  for (const c of more) for (const d of [`acme.com${c}x`, `acme.com${c}`, `${c}acme.com`, `ac${c}me.com`]) expect([d, normDomain(d)]).toEqual([d, undefined]);
  expect(normDomain("ACME.com.")).toBe("acme.com");
  expect(normDomain("müller.de")).toBe("xn--mller-kva.de");
  for (const e of ["acme.com/x", "acme.com?x"]) expect(() => parseArgRules({ a: { to: { email_domain: [e] } } })).toThrow("not valid");
});

test("the same on Node, where the domain parser cuts at / ? #", async () => {
  const src = join(tmp, "n.ts");
  writeFileSync(src, `import { emailProblem, normDomain } from ${JSON.stringify(join(import.meta.dir, "..", "src", "argrules.ts"))};
const out = [];
for (const c of ${JSON.stringify(more)}) for (const d of ["acme.com" + c + "x", "acme.com" + c, c + "acme.com", "ac" + c + "me.com"]) if (normDomain(d) !== undefined) out.push(d);
if (normDomain("müller.de") !== "xn--mller-kva.de") out.push("idn");
if (emailProblem("a@acme.com/x", ["acme.com"]) === undefined) out.push("email");
console.log(JSON.stringify(out));`);
  const b = await Bun.build({ entrypoints: [src], target: "node" });
  writeFileSync(join(tmp, "n.mjs"), await b.outputs[0]!.text());
  const r = Bun.spawnSync(["node", join(tmp, "n.mjs")]);
  expect(r.stderr.toString()).toBe("");
  expect(JSON.parse(r.stdout.toString())).toEqual([]);
});

test("an RFC 2047 encoded word is not a plain address; = and ? alone still are", () => {
  for (const v of ["=?utf-8?q?a=40evil.com?=@ok.com", "=?x?q?bcc=40evil.com=3e=20?=@ok.com", "a=?utf-8?b?eA==?=@ok.com", "=?utf-8?q?a@ok.com"]) expect([v, emailProblem(v, ["ok.com"])]).not.toEqual([v, undefined]);
  for (const v of ["a@ok.com", "a+b=c@ok.com", "what?@ok.com", "bounce+a=b.com@ok.com"]) expect([v, emailProblem(v, ["ok.com"])]).toEqual([v, undefined]);
});
