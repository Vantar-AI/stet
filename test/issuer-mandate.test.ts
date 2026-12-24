// Group 4 part G (F29, F52): the summary in a certificate is the mandate, and a certificate does not outlive it.
import { afterEach, beforeEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, issueIntoState, renewIntoState, requestPath, selfDeclare, writeRequest, type AgentCert, type AgentRequest, type Check } from "../src/agentcert";
import { delegate, keygen, statePaths } from "../src/issuer";
import { generateEd25519, privateKeyFromPem, sealWith } from "../src/keys";
import { folderPrivateKey, writeReceipt } from "../src/receipts";
import { addDays, today } from "../src/spec";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const AGENT = "agent:acme.example/bot";
const CHECKS: Check[] = ["entity", "responsible_person", "domain", "key_possession", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" }));
const JANE = { id: "person:jane@acme.example", key: generateEd25519().publicPem };
const MANDATE = {
  v: 1, type: "stet-mandate", agent: AGENT, actions: ["refund", "answer"], limits: [{ action: "refund", max_per_action: "250.00", max_per_day: "500", currency: "USD" }],
  human_approval_over: "100.00 USD", approvers: [JANE], arg_rules: { refund: { order: { max_length: 20 } } },
  on_behalf: "both", on_behalf_actions: { refund: "signed_only" }, on_behalf_requires_signature: true, approval_binds: ["tool"], amount_actions: ["refund"], signed_by: "person:jane@acme.example",
};
let tmp: string;
let op: string;
let state: string;
let key: string;
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-im-"));
  op = join(tmp, "op");
  state = join(tmp, "state");
  mkdirSync(op);
  writeReceipt(op, { kind: "read", agent: AGENT, tool: "get", facts: [] });
  const root = keygen("root", join(tmp, "k"));
  const issuing = keygen("issuing", join(tmp, "k"));
  key = issuing.private;
  delegate(state, privateKeyFromPem(readFileSync(root.private, "utf8")), { publicPem: readFileSync(issuing.public, "utf8"), role: "issuing", keyId: "i1", validFrom: addDays(today(), -100), validUntil: addDays(today(), 300), name: "TEST" });
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const file = (o: object = {}, name = "mandate.json") => {
  writeFileSync(join(tmp, name), JSON.stringify({ ...MANDATE, ...o }));
  return join(tmp, name);
};
const request = (f: string, id = AGENT) => buildRequest(op, { id, operator: "Acme Example Inc.", domain: "acme.example", mandateFile: f });
const forge = (req: AgentRequest, change: (m: Record<string, any>) => void) => {
  const { sig: _s, ...body } = structuredClone(req);
  change(body.mandate as never);
  return sealWith(folderPrivateKey(op), body) as AgentRequest;
};
const priv = () => privateKeyFromPem(readFileSync(key, "utf8"));
const issue = (req: AgentRequest, f?: string, o: object = {}) => issueIntoState(state, req, { level: "verified", checks: CHECKS, priv: priv(), ...(f ? { mandate: readFileSync(f) } : {}), ...o });
const renew = (serial: string, req: AgentRequest, f?: string, o: object = {}) => renewIntoState(state, serial, req, { reason: "scheduled", checks: CHECKS, priv: priv(), ...(f ? { mandate: readFileSync(f) } : {}), ...o }).cert;

test("F52: the issuer needs the mandate file, and builds the summary from it again", () => {
  const f = file();
  const req = request(f);
  expect(() => issue(req)).toThrow(/--mandate/);
  expect(() => issue(req, file({ actions: ["refund"] }, "other.json"))).toThrow(/not the mandate that the request names/);
  const cert = issue(req, f);
  expect(cert.mandate).toEqual(req.mandate);
  expect(cert.mandate.summary).toMatchObject({ on_behalf: "both", approval_binds: ["tool"], amount_actions: ["refund"], arg_rules: MANDATE.arg_rules });

  const forged: [string, (m: Record<string, any>) => void][] = [
    ["limits", (m) => (m.summary.limits[0].max_per_action = "1000000.00")],
    ["limits", (m) => delete m.summary.limits],
    ["actions", (m) => m.summary.actions.push("wire_transfer")],
    ["human_approval_over", (m) => delete m.summary.human_approval_over],
    ["approvers", (m) => (m.summary.approvers = [{ ...JANE, id: "person:mallory@acme.example" }])],
    ["arg_rules", (m) => delete m.summary.arg_rules],
    ["on_behalf_requires_signature", (m) => delete m.summary.on_behalf_requires_signature],
    ["approval_binds", (m) => delete m.summary.approval_binds],
    ["amount_actions", (m) => delete m.summary.amount_actions],
    ["signed_by", (m) => (m.signed_by = "person:mallory@acme.example")],
    ["summary", (m) => delete m.summary],
    ["counterparties", (m) => (m.summary.counterparties = null)],
    ["summary.limits", (m) => (m["summary.limits"] = m.summary.limits)],
    ["", (m) => ((m.format = "other"), delete m.summary)],
  ];
  for (const [field, change] of forged) {
    const bad = forge(req, change);
    for (const run of [() => issue(bad, f), () => renew(cert.serial, bad, f)]) {
      expect(run).toThrow(field ? new RegExp(`${field}|summary`) : /stet-mandate/);
    }
  }
  expect(() => renew(cert.serial, req)).toThrow(/--mandate/);
  expect(renew(cert.serial, req, f).mandate).toEqual(req.mandate);
});

test("F52: a mandate for another agent is refused; without an agent it is for any", () => {
  const f = file({ agent: "agent:acme.example/other" });
  expect(() => issue(request(f), f)).toThrow(/for agent:acme.example\/other/);
  const g = file({ agent: undefined });
  expect(issue(request(g), g).agent.id).toBe(AGENT);
});

test("F52, G4-023: a mandate of another format is a hash only: the file, or a word that nobody checked it", () => {
  writeFileSync(join(tmp, "m.pdf"), "%PDF mandate");
  const f = join(tmp, "m.pdf");
  const req = request(f);
  for (const run of [() => issue(req), () => renew(issue(req, f).serial, req)]) expect(run).toThrow(/--mandate <file>.*--mandate-not-checked/);
  expect(issue(req, undefined, { mandateNotChecked: true }).mandate.format).toBe("other");
  expect(() => issue(req, f, { mandateNotChecked: true })).toThrow(/do not go together/);
  // The word is not for a stet-mandate, also not for one that lost its summary on the way.
  const g = file();
  for (const r of [request(g), forge(request(g), (m) => delete m.summary), forge(request(g), (m) => ((m.format = "other"), delete m.summary))]) expect(() => issue(r, undefined, { mandateNotChecked: true })).toThrow(/--mandate <file> is required|needs mandate.summary/);
  expect(issue(req, f).mandate.format).toBe("other");
  expect(() => issue(req, file())).toThrow(/not the mandate that the request names/);
  for (const change of [(m: Record<string, any>) => (m.summary = { actions: ["refund"] }), (m: Record<string, any>) => (m.signed_by = "person:jane@acme.example")]) {
    expect(() => issue(forge(req, change), undefined, { mandateNotChecked: true })).toThrow(/--mandate <file> is required/);
    expect(() => issue(forge(req, change), f)).toThrow(/does not say what the mandate says/);
  }
});

test("F29: a certificate ends not later than its mandate, and an expired mandate gets none", () => {
  const end = addDays(today(), 20);
  const f = file({ expires: end });
  const req = request(f);
  const cert = issue(req, f);
  expect(cert.expires).toBe(end);
  expect(issue(req, f, { days: 5 }).expires).toBe(addDays(today(), 5));
  expect(renew(cert.serial, req, f).expires).toBe(end);
  // Its last day still counts, as for stet act check.
  const last = file({ expires: today() }, "last.json");
  expect(issue(request(last), last).expires).toBe(today());

  const gone = file({ expires: addDays(today(), -1) }, "gone.json");
  expect(() => request(gone)).toThrow(/expired on/);
  // A request from before that day.
  const old = buildRequest(op, { id: AGENT, operator: "Acme Example Inc.", domain: "acme.example", mandateFile: gone }, `${addDays(today(), -2)}T00:00:00.000Z`);
  expect(() => issue(old, gone)).toThrow(/expired on/);
  expect(() => renew(issue(req, f).serial, old, gone)).toThrow(/expired on/);
  expect(() => selfDeclare(op, old, { mandate: readFileSync(gone) })).toThrow(/expired on/);
  expect(selfDeclare(op, req, { mandate: readFileSync(f) }).expires).toBe(end);
  expect(() => selfDeclare(op, forge(req, (m) => m.summary.actions.push("wire")), { mandate: readFileSync(f) })).toThrow(/actions/);
});

test("F52: a certificate from before 0.24 without a mandate file can be renewed when the operator sends the file", () => {
  const f = file();
  const req = request(f);
  const cert = issue(req, f);
  // What 0.23 could sign: a summary that is not the mandate, here with one more action.
  const p = join(statePaths(state).certs, `${cert.serial}.json`);
  const { sig: _s, ...body } = structuredClone(cert);
  body.mandate.summary!.actions.push("wire_transfer");
  writeFileSync(p, JSON.stringify(sealWith(priv(), body)));
  expect(() => renew(cert.serial, forge(req, (m) => m.summary.actions.push("wire_transfer")), f)).toThrow(/actions/);
  expect(renew(cert.serial, req, f).mandate.summary!.actions).toEqual(["refund", "answer"]);
});

const cli = (...a: string[]) => {
  const r = spawnSync("bun", [CLI, ...a], { cwd: tmp, encoding: "utf8", env: { ...process.env, STET_MANDATE: "" } });
  return { code: r.status, out: r.stdout, err: r.stderr };
};
test("F29, F52: the commands", () => {
  const end = addDays(today(), 20);
  const f = file({ expires: end });
  writeFileSync(join(tmp, "checks.yml"), CHECKS.map((c) => `- id: ${c.id}\n  result: pass\n`).join(""));
  expect(cli("agent", "init", "--root", op, "--id", AGENT, "--operator", "Acme Example Inc.", "--domain", "acme.example", "--mandate", f).code).toBe(0);
  const args = (...x: string[]) => ["--level", "verified", "--checks", "checks.yml", "--key", key, "--state", state, "--json", ...x];
  const no = cli("issuer", "issue", requestPath(op), ...args());
  expect([no.code === 0, no.out + no.err]).toEqual([false, expect.stringContaining("--mandate <file>")]);
  expect(cli("issuer", "issue", requestPath(op), ...args("--mandate", join(tmp, "none.json"))).code).not.toBe(0);
  const hide = cli("issuer", "issue", requestPath(op), ...args("--mandate", f, "--hide", "mandate.summary.limits.refund", "--disclosures-out", join(tmp, "d.json")));
  expect([hide.code, JSON.parse(hide.out).expires]).toEqual([0, end]);
  // The one before hides the limit: this one shows it only on request.
  expect(cli("issuer", "issue", requestPath(op), ...args("--mandate", f))).toMatchObject({ code: 2, out: expect.stringContaining("--reveal mandate.summary.limits.refund") });
  const ok = cli("issuer", "issue", requestPath(op), ...args("--mandate", f, "--reveal", "mandate.summary.limits.refund"));
  const { serial, expires } = JSON.parse(ok.out) as AgentCert;
  expect([ok.code, expires]).toEqual([0, end]);
  expect(cli("issuer", "renew", serial, requestPath(op), "--reason", "scheduled", ...args()).code).not.toBe(0);
  expect(JSON.parse(cli("issuer", "renew", serial, requestPath(op), "--reason", "scheduled", ...args("--mandate", f)).out).expires).toBe(end);

  // G4-023: another format passes only with the word, and then with a warning.
  writeFileSync(join(tmp, "m.pdf"), "%PDF mandate");
  writeFileSync(join(tmp, "foreign.json"), JSON.stringify(request(join(tmp, "m.pdf"))));
  expect(cli("issuer", "issue", "foreign.json", ...args()).code).not.toBe(0);
  const word = cli("issuer", "issue", "foreign.json", ...args("--mandate-not-checked"));
  expect([word.code, word.err]).toEqual([0, expect.stringMatching(/warning:.*may be an expired Stet mandate/)]);
  expect(cli("issuer", "renew", JSON.parse(word.out).serial, "foreign.json", "--reason", "scheduled", ...args("--mandate-not-checked")).code).toBe(0);

  // agent init keeps the mandate for self-declare, out of git.
  const sd = cli("agent", "self-declare", "--root", op, "--json");
  expect([sd.code, JSON.parse(sd.out).expires, sd.err]).toEqual([0, end, ""]);
  expect(readFileSync(join(op, ".stet", ".gitignore"), "utf8")).toContain("agent/mandate.json");
  // A request of an older version, or of another mandate: say what was not checked.
  rmSync(join(op, ".stet", "agent", "mandate.json"));
  const plain = cli("agent", "self-declare", "--root", op, "--json");
  expect([plain.code, plain.err]).toEqual([0, expect.stringContaining("run stet agent init again")]);
  expect(cli("agent", "self-declare", "--root", op, "--json", "--mandate", f)).toMatchObject({ code: 0, err: "" });
  // G4-025: a request of another mandate than the kept copy (stet 0.23 keeps none, so an old copy stays).
  const other = cli("agent", "self-declare", "--root", op, "--json", "--mandate", file({ actions: ["refund"] }, "other.json"));
  expect([other.code === 0, other.out + other.err]).toEqual([false, expect.stringContaining("run stet agent init again")]);
  writeRequest(op, forge(JSON.parse(readFileSync(requestPath(op), "utf8")), (m) => m.summary.actions.push("wire")));
  expect(cli("agent", "self-declare", "--root", op, "--mandate", f).code).not.toBe(0);
  const gone = file({ expires: addDays(today(), -1) }, "gone.json");
  const init = cli("agent", "init", "--root", op, "--id", AGENT, "--operator", "Acme Example Inc.", "--domain", "acme.example", "--mandate", gone);
  expect([init.code === 0, init.out + init.err]).toEqual([false, expect.stringContaining("expired on")]);
  expect(existsSync(join(op, ".stet", "agent", "mandate.json"))).toBe(false);
}, 60_000);

test("agent init: the request shows what --hide hides, so it is only for this user and not for git, also in a folder of 0.23", () => {
  const f = file();
  const init = (...a: string[]) => cli("agent", "init", "--root", op, "--id", AGENT, "--operator", "Acme Example Inc.", "--domain", "acme.example", "--mandate", f, ...a);
  expect(init("--json").code).toBe(0);
  const files = [requestPath(op), join(op, ".stet", "agent", "mandate.json")];
  const gi = join(op, ".stet", ".gitignore");
  for (const p of files) {
    expect(statSync(p).mode & 0o777).toBe(0o600);
    chmodSync(p, 0o644);
  }
  expect(readFileSync(gi, "utf8").split("\n")).toContain("agent/request.json");
  writeFileSync(gi, "keys/private.pem\n");
  const again = init();
  for (const p of files) expect(statSync(p).mode & 0o777).toBe(0o600);
  expect(readFileSync(gi, "utf8").split("\n")).toContain("agent/request.json");
  const text = again.out + again.err;
  // The two files, and why they stay out of git. Nobody signed this mandate, so it does not say to send them (0.26).
  for (const p of files) expect(text).toContain(p);
  expect(text).toContain("nobody signed the mandate");
  expect(text).toMatch(/--hide/);
}, 60_000);
