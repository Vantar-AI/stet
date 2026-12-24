// Since 0.24 (F61): a renewal keeps the fields hidden that the old certificate hides.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterEach, beforeEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certSha, renewIntoState, type AgentCert, type RenewOptions } from "./helpers/agentcert";
import { applyDisclosures } from "../src/disclose";
import { generateEd25519, privateKeyFromPem, sealWith } from "../src/keys";
import { folderPrivateKey } from "../src/receipts";
import { verifyRegistry } from "../src/registry";
import { at, json, PASS, world, type World } from "./helpers/registry-world";

let tmp: string;
let w: World;
let made: string[];
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-hide-"));
  delete process.env.STET_TODAY;
  delete process.env.STET_TRUST_ROOTS;
  w = world(tmp);
  made = [];
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

const LIMITS = { limits: [{ action: "pay", max_per_action: "777.00", currency: "USD" }, { action: "refund", max_per_action: "50.00", currency: "USD" }] };
const HIDE = ["agent.purpose", "operator.contact", "mandate.summary.limits.pay"];
const acme = (extra: object = LIMITS) => {
  const o = w.op("acme", ["pay", "refund"], extra);
  return { ...o, req: () => buildRequest(o.root, { id: o.id, operator: "acme", domain: o.domain, mandateFile: o.mandate, purpose: "secret purpose", contact: "secret@acme.example", responsible: "person:j@acme.example" }) };
};
const sd = (c: AgentCert) => (c as unknown as { _sd?: string[] })._sd ?? [];
const opts = (x: Partial<RenewOptions> = {}): RenewOptions => ({ reason: "scheduled", checks: PASS, priv: w.iss.priv, registry: "https://stet.vantar.xyz", issued: at(-10), onDisclosures: (d) => (made = d), ...x });
const paths = () => made.map((d) => JSON.parse(Buffer.from(d, "base64url").toString())[1] as string).sort();

test("a renewal without a flag hides the same fields, names them, and gives new disclosures", () => {
  const o = acme();
  const old = w.issue(o, w.iss, at(-90), { hide: HIDE, onDisclosures: (d) => (made = d) });
  const before = made;
  const r = renewIntoState(w.state, old.serial, o.req(), opts());
  expect(r.hidden).toEqual([...HIDE].sort());
  expect(paths()).toEqual([...HIDE].sort());
  expect(JSON.stringify(r.cert)).not.toMatch(/secret|777\.00/);
  expect(sd(r.cert).length).toBe(3);
  expect(sd(r.cert)).not.toEqual(sd(old));
  expect(made.some((d) => before.includes(d))).toBe(false);
  expect(applyDisclosures(r.cert, made)).toMatchObject({ hidden: 0, problems: [], view: { operator: { contact: "secret@acme.example" } } });
  // What the old certificate shows stays visible, and a second renewal still hides.
  expect(r.cert.operator.responsible_person).toBe("person:j@acme.example");
  expect(renewIntoState(w.state, r.cert.serial, o.req(), opts({ issued: at(-5) })).hidden).toEqual([...HIDE].sort());
});

test("--hide adds a field, --reveal shows one on purpose, a new limit is hidden when limits were, and a bad name is refused", () => {
  const o = acme();
  const old = w.issue(o, w.iss, at(-90), { hide: HIDE, onDisclosures: (d) => (made = d) });
  const files = () => readdirSync(join(w.state, "certs")).length;
  const no = (x: Partial<RenewOptions>) => () => renewIntoState(w.state, old.serial, o.req(), opts(x));
  expect(no({ reveal: ["operator.legal_name"] })).toThrow("cannot be hidden");
  expect(no({ reveal: ["agent.purpose"], hide: ["agent.purpose"] })).toThrow("agent.purpose");
  expect(no({ onDisclosures: undefined })).toThrow("agent.purpose, mandate.summary.limits.pay, operator.contact");
  expect(files()).toBe(1);
  writeFileSync(o.mandate, JSON.stringify({ ...json(o.mandate), actions: ["pay", "refund", "wire"], limits: [...LIMITS.limits, { action: "wire", max_per_action: "888.00", currency: "USD" }] }));
  const r = renewIntoState(w.state, old.serial, o.req(), opts({ hide: ["operator.responsible_person"], reveal: ["operator.contact"] }));
  expect(r.hidden).toEqual(["agent.purpose", "mandate.summary.limits.pay", "mandate.summary.limits.wire", "operator.responsible_person"]);
  expect(r.cert.operator.contact).toBe("secret@acme.example");
  // Nothing was hidden: a renewal is as before, and needs no place for disclosures.
  const plain = w.op("plain");
  const c = w.issue(plain);
  expect(renewIntoState(w.state, c.serial, plain.req(), opts({ onDisclosures: undefined }))).toMatchObject({ hidden: [] });
});

test("registry verify names a renewed certificate that shows what the old one hid", async () => {
  const o = acme();
  const old = w.issue(o, w.iss, at(-90), { hide: HIDE, onDisclosures: (d) => (made = d) });
  const good = renewIntoState(w.state, old.serial, o.req(), opts({ issued: at(-20) })).cert;
  w.refresh();
  const check = () => verifyRegistry(w.build(), { roots: [w.root.pem] });
  expect(await check()).toMatchObject({ ok: true, warnings: [] });
  const open = renewIntoState(w.state, good.serial, o.req(), opts({ reveal: HIDE })).cert;
  w.refresh();
  const r = await check();
  expect(r.ok).toBe(true);
  expect(r.warnings.length).toBe(1);
  expect(r.warnings[0]).toStartWith(`${open.serial}: shows agent.purpose, mandate.summary.limits.pay, operator.contact`);
  expect(r.warnings[0]).toContain(good.serial);
});

test("CLI: issuer renew writes the disclosures, names the hidden fields, and stops without --disclosures-out", () => {
  const o = acme();
  const k = generateEd25519();
  w.del({ pem: k.publicPem, priv: privateKeyFromPem(k.privatePem) }, "issuing", "iss-2", { ts: at(-100) });
  const old = w.issue(o, w.iss, at(-90), { hide: HIDE, onDisclosures: (d) => (made = d) });
  const args = ["issuer", "renew", old.serial, w.file(o.req(), "req.json"), "--mandate", o.mandate, "--reason", "scheduled", "--checks", w.file(PASS.map((c) => `- { id: ${c.id}, result: pass }`).join("\n"), "checks.yml"), "--key", w.file(k.privatePem, "k.pem"), "--state", w.state, "--registry", "https://stet.vantar.xyz"];
  const cli = (...more: string[]) => spawnSync("bun", [join(import.meta.dir, "..", "src", "cli.ts"), ...args, ...more], { encoding: "utf8", env: { ...process.env, STET_TEST: "1" } });
  const no = cli();
  expect(no.status).toBe(2);
  expect(no.stdout + no.stderr).toContain("agent.purpose, mandate.summary.limits.pay, operator.contact");
  expect(readdirSync(join(w.state, "certs")).length).toBe(1);
  const f = join(tmp, "d.json");
  const yes = cli("--disclosures-out", f, "--json");
  expect([yes.status, yes.stderr.split("\n").length]).toEqual([0, 2]);
  expect(yes.stderr).toContain("mandate.summary.limits.pay: the certificate shows the sha256 of the mandate file"); // no random comment in it
  expect(JSON.parse(yes.stdout).hidden_fields).toEqual([...HIDE].sort());
  expect(existsSync(f)).toBe(true);
  expect(JSON.parse(readFileSync(f, "utf8")).length).toBe(3);
  const cert = readFileSync(join(w.state, "certs", `${JSON.parse(yes.stdout).serial}.json`), "utf8");
  expect(cert).not.toMatch(/secret|777\.00/);
  // G9-006: the salts are nowhere else, so a second run never writes over them; and nobody else reads the file.
  expect(statSync(f).mode & 0o777).toBe(0o600);
  const kept = readFileSync(f, "utf8");
  const next = JSON.parse(yes.stdout).serial;
  const again = spawnSync("bun", [join(import.meta.dir, "..", "src", "cli.ts"), ...args.map((a) => (a === old.serial ? next : a)), "--disclosures-out", f], { encoding: "utf8", env: { ...process.env, STET_TEST: "1" } });
  expect([again.status, again.stdout + again.stderr]).toEqual([2, expect.stringContaining("exists: not overwriting it")]);
  expect([readFileSync(f, "utf8") === kept, readdirSync(join(w.state, "certs")).length]).toEqual([true, 2]);
  // A second `issue` for the agent keeps nothing hidden by itself: it asks before it signs.
  const issue = (...more: string[]) => spawnSync("bun", [join(import.meta.dir, "..", "src", "cli.ts"), "issuer", "issue", args[3]!, "--level", "verified", "--mandate", o.mandate, ...args.slice(8), "--json", ...more], { encoding: "utf8", env: { ...process.env, STET_TEST: "1" } });
  const asked = issue();
  expect([asked.status, asked.stdout + asked.stderr]).toEqual([2, expect.stringContaining("--reveal agent.purpose,mandate.summary.limits.pay,operator.contact")]);
  expect(readdirSync(join(w.state, "certs")).length).toBe(2);
  expect(issue("--reveal", "agent.purpose,operator.contact", "--hide", "mandate.summary.limits.pay", "--disclosures-out", join(tmp, "d2.json"))).toMatchObject({ status: 0, stderr: expect.stringContaining("sha256 of the mandate file") });
}, 60_000);

test("G9-001: a limit that was shown and has another value now, and a field that one in the middle did not have", async () => {
  const LIMIT = "mandate.summary.limits.pay";
  const warnings = async () => (w.refresh(), (await verifyRegistry(w.build(), { roots: [w.root.pem] })).warnings.join("\n"));
  for (const choice of ["hide", "reveal"] as const) {
    // A certificate of 0.23.0: two limits for one action, the first one hidden.
    const o = w.op(choice, ["pay"], { limits: LIMITS.limits.slice(0, 1) });
    const first = w.issue(o, w.iss, at(-90), { hide: [LIMIT], onDisclosures: () => {} });
    const { sig: _s, ...body } = structuredClone(first);
    body.mandate.summary!.limits = [{ action: "pay", max_per_action: "10.00", currency: "EUR" }];
    const old = sealWith(w.iss.priv, body) as unknown as AgentCert;
    writeFileSync(join(w.state, "certs", `${first.serial}.json`), JSON.stringify(old));
    const logFile = join(w.state, "log.jsonl");
    const lines = readFileSync(logFile, "utf8").trimEnd().split("\n");
    const { sig: _l, ...last } = JSON.parse(lines.at(-1)!);
    writeFileSync(logFile, [...lines.slice(0, -1), JSON.stringify(sealWith(w.iss.priv, { ...last, cert_sha256: certSha(old) }))].join("\n") + "\n");
    const go = (x: Partial<RenewOptions> = {}) => renewIntoState(w.state, old.serial, o.req(), opts(x));
    expect(go).toThrow(/limits\.pay: the new limit is not the one that .* --reveal .* --hide/s);
    const made = go({ [choice]: [LIMIT] });
    expect([choice, made.hidden, JSON.stringify(made.cert).includes("777.00")]).toEqual([choice, choice === "hide" ? [LIMIT] : [], choice === "reveal"]);
    if (choice === "hide") expect(await warnings()).toBe("");
    else expect(await warnings()).toContain(`${made.cert.serial}: shows ${LIMIT} with another value than ${old.serial}`);
  }
});

test("G9-001: the whole chain of renewals counts", async () => {
  const contact = { current: "secret@acme.example" as string | undefined };
  const o = w.op("chain");
  const req = () => buildRequest(o.root, { id: o.id, operator: "chain", domain: o.domain, mandateFile: o.mandate, contact: contact.current });
  const one = w.issue({ ...o, req }, w.iss, at(-90), { hide: ["operator.contact"], onDisclosures: () => {} });
  contact.current = undefined;
  const two = renewIntoState(w.state, one.serial, req(), opts({ issued: at(-60), onDisclosures: undefined }));
  expect([sd(two.cert), two.hidden]).toEqual([[], []]);
  contact.current = "secret@acme.example";
  expect(() => renewIntoState(w.state, two.cert.serial, req(), opts({ onDisclosures: undefined }))).toThrow("operator.contact");
  const three = renewIntoState(w.state, two.cert.serial, req(), opts({ issued: at(-30), reveal: ["operator.contact"] })).cert;
  expect(three.operator.contact).toBe("secret@acme.example");
  w.refresh();
  expect((await verifyRegistry(w.build(), { roots: [w.root.pem] })).warnings.join("\n")).toMatch(new RegExp(`${three.serial}: shows operator\\.contact`));
  // Shown on purpose once: the next renewal does not ask again.
  expect(renewIntoState(w.state, three.serial, req(), opts({ onDisclosures: undefined })).hidden).toEqual([]);
});

test("--mandate, --mandate-not-checked, --hide and --reveal together: the check sees every value, the certificate and all output hide them", () => {
  const k = generateEd25519();
  w.del({ pem: k.publicPem, priv: privateKeyFromPem(k.privatePem) }, "issuing", "iss-2", { ts: at(-100) });
  const SECRET = /secret|777\.00|888\.00/;
  let n = 0;
  const run = (what: string[], req: unknown, ...more: string[]) => {
    const d = join(tmp, `d${++n}.json`);
    const r = spawnSync("bun", [join(import.meta.dir, "..", "src", "cli.ts"), "issuer", ...what, w.file(req, "req.json"), "--checks", w.file(PASS.map((c) => `- { id: ${c.id}, result: pass }`).join("\n"), "checks.yml"), "--key", w.file(k.privatePem, "k.pem"), "--state", w.state, "--disclosures-out", d, ...more], { encoding: "utf8", env: { ...process.env, STET_TEST: "1" } });
    const serial = r.status === 0 ? (JSON.parse(r.stdout).serial as string) : "";
    const file = serial ? join(w.state, "certs", `${serial}.json`) : "";
    return { code: r.status, text: r.stdout + r.stderr, serial, cert: file ? readFileSync(file, "utf8") : "", shown: file ? applyDisclosures(json<AgentCert>(file), json<string[]>(d)).view : undefined, made: existsSync(d) };
  };
  const o = acme();
  const good = run(["issue"], o.req(), "--level", "verified", "--mandate", o.mandate, "--hide", HIDE.join(","));
  expect([good.code, good.text]).toEqual([0, expect.not.stringMatching(SECRET)]);
  expect(good.cert).not.toMatch(SECRET);

  // Another amount under a field that stays hidden: the check compares the full values, names the field, shows no value.
  const forge = (change: (m: Record<string, any>) => void) => {
    const { sig: _s, ...body } = structuredClone(o.req());
    change(body.mandate);
    return sealWith(folderPrivateKey(o.root), body);
  };
  const renew = ["renew", good.serial];
  const always = ["--reason", "scheduled"];
  for (const change of [(m: any) => (m.summary.limits[0].max_per_action = "888.00"), (m: any) => m.summary.limits.shift()]) {
    for (const more of [[], ["--reveal", "agent.purpose"], ["--hide", "mandate.summary.limits.refund"]]) {
      const bad = run(renew, forge(change), ...always, "--mandate", o.mandate, ...more);
      expect([bad.code === 0, bad.made, bad.text]).toEqual([false, false, expect.stringContaining("mandate.summary.limits")]);
      expect(bad.text).not.toMatch(SECRET);
    }
  }
  // No way around the check, and no value in the refusal.
  for (const more of [[], ["--mandate-not-checked"], ["--mandate", o.mandate, "--mandate-not-checked"]]) {
    const bad = run(renew, o.req(), ...always, ...more, "--reveal", "agent.purpose", "--hide", "mandate.summary.limits.refund");
    expect([bad.code === 0, bad.made, bad.text]).toEqual([false, false, expect.stringContaining("--mandate")]);
    expect(bad.text).not.toMatch(SECRET);
  }
  expect(readdirSync(join(w.state, "certs")).length).toBe(1);

  // All at once: one more hidden, one shown on purpose. Only the person who asked for it sees a value.
  const all = run(renew, o.req(), ...always, "--mandate", o.mandate, "--hide", "mandate.summary.limits.refund", "--reveal", "agent.purpose");
  expect([all.code, all.text]).toEqual([0, expect.not.stringMatching(SECRET)]);
  expect(all.cert).toContain("secret purpose");
  expect(all.cert).not.toMatch(/secret@|777\.00|50\.00/);
  expect(all.shown).toMatchObject({ mandate: { summary: { limits: LIMITS.limits } }, operator: { contact: "secret@acme.example" } });

  // A mandate of another format: a hash, the word, and the same hidden fields.
  writeFileSync(join(tmp, "m.pdf"), "%PDF mandate");
  const foreign = buildRequest(o.root, { id: o.id, operator: "acme", domain: o.domain, mandateFile: join(tmp, "m.pdf"), purpose: "secret purpose", contact: "secret@acme.example", responsible: "person:j@acme.example" });
  const word = run(["renew", all.serial], foreign, ...always, "--mandate-not-checked", "--hide", "agent.purpose");
  expect([word.code, word.text]).toEqual([0, expect.stringContaining("may be an expired Stet mandate")]);
  expect(word.text + word.cert).not.toMatch(SECRET);

  // A second `issue` (since 0.24 it compares with the certificates before it): the same four switches, the same rules.
  const before = readdirSync(join(w.state, "certs")).length;
  const issue = ["issue"];
  const asks = run(issue, o.req(), "--level", "verified", "--mandate", o.mandate);
  expect([asks.code, asks.made, asks.text]).toEqual([2, false, expect.stringMatching(/--reveal .*mandate\.summary\.limits\.pay.*operator\.contact/)]);
  const skips = run(issue, o.req(), "--level", "verified", "--mandate-not-checked", "--hide", HIDE.join(","));
  expect([skips.code === 0, skips.text]).toEqual([false, expect.stringContaining("--mandate")]);
  const wrong = run(issue, forge((m) => (m.summary.limits[0].max_per_action = "888.00")), "--level", "verified", "--mandate", o.mandate, "--hide", HIDE.join(","));
  expect([wrong.code === 0, wrong.text]).toEqual([false, expect.stringContaining("mandate.summary.limits")]);
  expect(asks.text + skips.text + wrong.text).not.toMatch(SECRET);
  expect(readdirSync(join(w.state, "certs")).length).toBe(before);
  const both = run(issue, o.req(), "--level", "verified", "--mandate", o.mandate, "--hide", "mandate.summary.limits.pay,operator.contact", "--reveal", "agent.purpose,mandate.summary.actions,mandate.summary.limits.refund"); // the one before had no summary
  expect([both.code, both.text]).toEqual([0, expect.not.stringMatching(SECRET)]);
  expect(both.cert).toContain("secret purpose");
  expect(both.cert).toContain("50.00");
  expect(both.cert).not.toMatch(/secret@|777\.00/);
}, 60_000);

test("a certificate file of the state that holds no certificate is named, not a raw error", () => {
  const w = world(tmp, "damaged");
  const o = w.op("damaged");
  const cert = w.issue(o);
  const file = join(w.state, "certs", `${cert.serial}.json`);
  for (const text of ["null", "[]", "{}", '"x"']) {
    writeFileSync(file, text);
    for (const run of [() => w.issue(o), () => renewIntoState(w.state, cert.serial, o.req(), { reason: "scheduled", priv: w.iss.priv } as never)]) expect(run).toThrow(`${file} is not an agent certificate (damaged): restore this file`);
  }
});
