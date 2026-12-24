// The commands around the 16 questions, as a company, a buyer and an auditor run them (ANSWERS.md, AUDITORS.md).
import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RULES } from "../src/buyrule";
import { validator } from "./helpers/schema";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const DAY = new Date().toISOString().slice(0, 10);
const AGENT = "agent:acme.example/pay";
let tmp: string, op: string;
const run = (...args: string[]) => {
  const env: Record<string, string> = { PATH: process.env.PATH!, HOME: join(tmp, "home"), STET_STATE_DIR: join(tmp, "state"), STET_TEST: "1" };
  const r = Bun.spawnSync([process.execPath, CLI, ...args], { cwd: tmp, env });
  const text = r.stdout.toString();
  return { code: r.exitCode, text, err: r.stderr.toString(), json: (() => { try { return JSON.parse(text); } catch { return undefined; } })() };
};
const ok = (...args: string[]) => {
  const r = run(...args);
  if (r.code !== 0) throw new Error(`${args.join(" ")}: ${r.text}${r.err}`);
  return r.json;
};
const init = () => run("agent", "init", "--root", op, "--id", AGENT, "--operator", "Acme GmbH", "--domain", "acme.example", "--mandate", join(op, "mandate.json"), "--responsible", "person:jane@acme.example").json;
const NEW = (...x: string[]) => ["mandate", "new", join(op, "mandate.json"), "--root", op, "--agent", AGENT, "--by", "person:jane@acme.example", "--action", "payment.send,invoice.read", ...x];
const MONEY = () => ["--amount-actions", "payment.send", "--max-per-action", "500", "--max-per-day", "2000", "--currency", "EUR", "--approval-over", "250.00 EUR", "--approver", `person:ben@acme.example=${join(tmp, "ben", "person.pub.pem")}`];
const cert = () => join(op, ".stet", "agent", "self-declared.json");
const audit = (...x: string[]) => run("report", "--audit", "--root", op, "--from", DAY, "--to", DAY, "--cert", cert(), "--offline", ...x);
const answer = (s: any, id: string) => s.rows.find((r: any) => r.id === id);

beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-answers-cli-"));
  op = join(tmp, "op");
  mkdirSync(op);
  mkdirSync(join(tmp, "home"));
  for (const p of ["jane", "ben"]) ok("person", "keygen", "--no-password", "--out", join(tmp, p), "--root", op);
  ok("init", "--root", op);
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

test("mandate new refuses half a limit, an approval without a key and a wrong amount; it writes nothing then", () => {
  for (const x of [["--max-per-action", "500"], ["--amount-actions", "payment.send", "--max-per-action", "500", "--currency", "EUR"], ["--approval-over", "250.00 EUR"], ["--amount-actions", "other", "--max-per-action", "5", "--max-per-day", "9", "--currency", "EUR"], ["--expires", "soon"]]) {
    expect([x, run(...NEW(...x)).code]).toEqual([x, 2]);
    expect(existsSync(join(op, "mandate.json"))).toBe(false);
  }
  ok(...NEW(...MONEY()));
  expect(JSON.parse(readFileSync(join(op, "mandate.json"), "utf8"))).toMatchObject({ limits: [{ action: "payment.send", max_per_day: "2000" }], amount_actions: ["payment.send"], human_approval_over: "250.00 EUR" });
  expect(run(...NEW(...MONEY())).code).toBe(2); // never over an existing mandate
});

test("agent init says that the mandate is not signed, and names the files only when they are complete", () => {
  const before = init();
  expect(before.send).toBeUndefined();
  expect(before.next).toBe("stet ready");
  expect(before.warnings.join()).toContain("nobody signed the mandate");
  expect(run("ready", "--root", op, "--offline").json.order.ready).toBe(false);
  ok("person", "add", "person:jane@acme.example", "--pub", join(tmp, "jane", "person.pub.pem"), "--root", op);
  ok("mandate", "sign", join(op, "mandate.json"), "--by", "person:jane@acme.example", "--key", join(tmp, "jane", "person.pem"), "--root", op);
  expect(init().send).toContain("send these two files");
  const r = run("ready", "--root", op, "--offline").json;
  expect([r.order.ready, r.certificate, r.sheet.rows.length]).toEqual([true, "draft", 16]);
  expect(existsSync(cert())).toBe(false); // ready writes nothing
});

test("ready reads the log and the stop test; a rule that is not met is exit 1, a wrong rule is exit 2", () => {
  ok("agent", "self-declare", "--root", op);
  ok("act", "record", "--root", op, "--agent", AGENT, "--mandate", join(op, "mandate.json"), "--action", "payment.send", "--amount", "100.00", "--currency", "EUR", "--decision", "allow", "--outcome", "ok");
  ok("agent", "drill", "--root", op, "--agent", AGENT, "--mandate", join(op, "mandate.json"), "--by", "person:jane@acme.example");
  const r = run("ready", "--root", op, "--offline", "--rule", "payments");
  expect(r.code).toBe(1);
  expect(answer(r.json.sheet, "inside_limits")).toMatchObject({ answer: "yes" });
  expect(answer(r.json.sheet, "stop_tested")).toMatchObject({ answer: "yes" });
  expect(r.json.rule.missing.map((m: any) => m.id)).toContain("company_known");
  for (const rule of ["nothing", "", join(op, "mandate.json")]) expect([rule, run("ready", "--root", op, "--offline", "--rule", rule).code]).toEqual([rule, 2]);
  expect(run("ready", "--root", op, "--offline", "--lang", "fr").code).toBe(2);
});

test("the person who signed the mandate signs the answers; the buyer reads them from the file", () => {
  const list = join(tmp, "a.json");
  const out = join(tmp, "signed.json");
  writeFileSync(list, JSON.stringify([{ id: "people_review", answer: "yes", on: DAY, note: "20 payments each week" }]));
  const sign = (who: string, file = out) => run("answers", "sign", list, "--root", op, "--by", `person:${who}@acme.example`, "--key", join(tmp, who, "person.pem"), "--out", file);
  expect(sign("ben").code).toBe(2);
  const r = sign("jane");
  expect(r.code).toBe(0);
  // The person sees the question and each word that the signature covers.
  for (const part of ["Do people review samples", "YES", "20 payments each week", "person:jane@acme.example", AGENT]) expect(r.err).toContain(part);
  expect(sign("jane").code).toBe(2); // not over an existing file
  expect(validator("answers.v1.schema.json")(JSON.parse(readFileSync(out, "utf8")))).toEqual([]);
  const v = run("agent", "verify", cert(), "--offline", "--require", "customer-service", "--answers", out);
  expect(v.code).toBe(1);
  expect(answer(v.json.answers, "people_review").findings[0]).toMatchObject({ answer: "yes", source: "company", who: "person:jane@acme.example" });
  const changed = { ...JSON.parse(readFileSync(out, "utf8")), expires: DAY };
  writeFileSync(join(tmp, "changed.json"), JSON.stringify(changed));
  const bad = run("agent", "verify", cert(), "--offline", "--questions", "--answers", join(tmp, "changed.json")).json;
  expect(answer(bad.answers, "people_review").answer).toBe("not_checked");
  expect(bad.answers.notes[0].en).toContain("do not count");
});

test("agent verify --require does not take a log with it, and names the command that does", () => {
  const log = join(tmp, "log.jsonl");
  writeFileSync(log, "");
  const r = run("agent", "verify", cert(), "--offline", "--require", "payments", "--receipts", log);
  expect([r.code, r.text.includes("report --audit --questions")]).toEqual([2, true]);
});

test("a bank file: the payment that went around the log is named, exit 1, and stands in the paper", () => {
  const bank = join(tmp, "bank.csv");
  const paper = join(tmp, "paper.md");
  const map = ["--map", "date=Tag,amount=Betrag,currency=EUR,ref=Zweck,decimal=comma,only=negative"];
  writeFileSync(bank, `Tag;Betrag;Zweck\n${DAY};-100,00;RE-1\n${DAY};-9.900,00;Beratung | <b>Mai</b>\n${DAY};50,00;Eingang\n`);
  const r = audit("--questions", "--lang", "de", "--ledger", bank, ...map, "--paper", paper);
  expect(r.code).toBe(1);
  expect(r.json.ledger).toMatchObject({ payments: 2, matched: [{}], no_receipt: [{ row: 3, amount: "9900" }] });
  expect(answer(r.json.answers, "log_complete").answer).toBe("no");
  const text = readFileSync(paper, "utf8");
  for (const part of ["# Arbeitspapier", "kein Prüfungsurteil", "9900 EUR", "Zahlungen ohne Beleg"]) expect(text).toContain(part);
  expect(text).not.toContain("<b>"); // a bank text cannot write into the paper
  expect(audit("--questions", "--paper", paper).code).toBe(2); // never over an existing paper
  writeFileSync(bank, `Tag;Betrag;Zweck\n${DAY};-100,00;RE-1\n`);
  const good = audit("--questions", "--ledger", bank, ...map);
  expect([good.code, answer(good.json.answers, "log_complete").answer]).toEqual([0, "yes"]);
  for (const x of [["--ledger", bank], ["--map", "date=Tag"], ["--ledger", bank, ...map, "--ledger-days", "99"], ["--ledger", bank, "--map", "date=Tag,amount=Nope,currency=EUR"]]) expect([x, audit(...x).code]).toEqual([x, 2]);
  writeFileSync(bank, Buffer.from(`Tag;Betrag;Zweck\n${DAY};-100,00;M\xfcller\n`, "latin1"));
  const latin = audit("--ledger", bank, ...map);
  expect([latin.code, latin.text.includes("UTF-8")]).toEqual([2, true]);
});

test("what the log shows becomes a list that an auditor can sign", () => {
  const f = join(tmp, "from-log.json");
  audit("--answers-draft", f);
  const rows = JSON.parse(readFileSync(f, "utf8"));
  expect(rows.map((r: any) => r.id)).toContain("stop_tested");
  for (const r of rows) expect([r.id, ["yes", "no"].includes(r.answer), r.note.startsWith(DAY)]).toEqual([r.id, true, true]);
  const out = join(tmp, "firm.json");
  const r = run("answers", "sign", f, "--root", op, "--by", "org:firm.example", "--cert", cert(), "--key", join(tmp, "ben", "person.pem"), "--out", out);
  expect([r.code, r.err.includes("org:firm.example")]).toEqual([0, true]);
});

test("answers draft: the model command gets the text, and only a real quote comes back", () => {
  const model = join(tmp, "model.sh");
  const doc = join(tmp, "policy.md");
  const quote = "The controller reviews 20 payments of the agent each week.";
  writeFileSync(doc, `# Policy\n${quote}\n`);
  writeFileSync(model, `#!/bin/sh\ncat > ${join(tmp, "seen.txt")}\necho '${JSON.stringify({ answers: [{ id: "people_review", answer: "yes", document: "policy.md", quote }, { id: "changes_approved", answer: "yes", document: "policy.md", quote: "Two people approve every change of the agent." }] })}'\n`);
  chmodSync(model, 0o755);
  const out = join(tmp, "draft.json");
  const r = run("answers", "draft", doc, "--root", op, "--model-cmd", model, "--out", out);
  expect(r.code).toBe(0);
  expect(readFileSync(join(tmp, "seen.txt"), "utf8")).toContain(quote);
  expect(JSON.parse(readFileSync(out, "utf8")).map((a: any) => a.id)).toEqual(["people_review"]);
  expect(run("answers", "draft", doc, "--root", op, "--model-cmd", "model.sh", "--out", join(tmp, "d2.json")).code).toBe(2); // no path: no program from PATH
  expect(run("answers", "draft", doc, "--root", op).code).toBe(2);
});

test("the example rules pass the schema of a rule", () => {
  for (const r of Object.values(RULES)) expect(validator("rule.v1.schema.json")(r)).toEqual([]);
});
