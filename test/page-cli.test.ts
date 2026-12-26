// `stet page` (PAGES.md): what the commands send, and that nothing is sent before a person says so. The server here only
// writes down what comes in. The checks of a server are in test/page.test.ts.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPageRequest, type PageRequest } from "../src/page";
import { pageWorld, type PageAgent } from "./helpers/page-world";

let tmp: string, bot: PageAgent, server: ReturnType<typeof Bun.serve>, site: string, answer: Response | undefined;
const got: PageRequest[] = [];
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "stet-page-cli-"));
  bot = pageWorld(tmp).agent("acme.example", "bot", { money: true, hide: ["operator.responsible_person"] });
  mkdirSync(join(bot.root, ".stet/agent"), { recursive: true });
  writeFileSync(join(bot.root, ".stet/agent/self-declared.json"), JSON.stringify(bot.cert));
  writeFileSync(join(bot.root, ".stet/agent/disclosures.json"), JSON.stringify(bot.disclosures()));
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (r) => {
      got.push((await r.json()) as PageRequest);
      return answer ?? Response.json({ ok: true, page: `${site}/c/acme.example`, agent_page: `${site}/c/acme.example/bot`, links: [] });
    },
  });
  site = `http://127.0.0.1:${server.port}`;
});
afterAll(() => {
  void server.stop(true);
  rmSync(tmp, { recursive: true, force: true });
});
const stet = async (args: string[], env: Record<string, string> = {}, cwd = bot.root) => {
  const { STET_AGENT: _a, STET_PAGE_SITE: _s, ...own } = process.env;
  const p = Bun.spawn([process.execPath, join(import.meta.dir, "../src/cli.ts"), "page", ...args], { cwd, env: { ...own, STET_STATE_DIR: join(tmp, "state"), ...env } as Record<string, string>, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  const [text, err] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
  return { code: await p.exited, err, json: JSON.parse(text || "null") };
};

test("the entry for the domain, and the server: --to, then STET_PAGE_SITE, then the one of Stet", async () => {
  // Since 0.29 without the serial: the key is enough for a self-declared certificate, and a renewal changes nothing here.
  const { serial: _, ...entry } = bot.entry();
  expect((await stet(["domain"])).json.entry).toEqual(entry);
  // Without --yes nothing is sent, so these ask no server at all.
  const at = async (args: string[], env?: Record<string, string>) => (await stet(["publish", ...args], env)).json.terms;
  expect(await at([])).toBe("https://trust.vantar.xyz/terms");
  expect(await at([], { STET_PAGE_SITE: "https://pages.example" })).toBe("https://pages.example/terms");
  expect(await at(["--to", site], { STET_PAGE_SITE: "https://pages.example" })).toBe(`${site}/terms`);
  expect((await stet(["publish", "--yes", "--to", "http://pages.example"])).json.error.message).toContain("https://");
  expect((await stet(["publish", "--yes", "--to", "https://pages.example/x"])).json.error.message).toContain("host name");
});

test("without --yes nothing leaves this computer, and the list has both halves", async () => {
  const r = await stet(["publish", "--to", site]);
  expect([r.code, r.json.sent, got.length]).toEqual([1, false, 0]);
  expect(JSON.stringify(r.json.everybody)).not.toContain("jane@");
  expect(JSON.stringify(r.json.server_only)).toContain("jane@acme.example");
  expect(r.json.hidden_fields).toBe(1); // and nobody gets its value
  for (const a of [["share", "--for", "Buyer Ltd"], ["withdraw"]]) expect((await stet([...a, "--to", site])).code).toBeGreaterThan(0);
  for (const a of [["publish"], ["withdraw"], ["search", "on"], ["share", "--for", "x"], ["unshare", "x"]]) expect((await stet([...a, "--yes", "--to", site], { STET_AGENT: "agent:acme.example/bot" })).json.error.code).toBe("PERSON_ONLY");
  expect(got).toEqual([]);
});

test("publish sends one signed request for this server, without a closed field", async () => {
  expect((await stet(["publish", "--yes", "--to", site])).json).toMatchObject({ ok: true, agent_page: `${site}/c/acme.example/bot` });
  const r = got.pop()!;
  expect(checkPageRequest(r, { site, now: new Date() }).ok).toBe(true);
  expect(r.body).toMatchObject({ answers: [], show: [] });
  expect(JSON.stringify(r)).not.toContain(bot.disclosures()[0]!);
  expect((await stet(["publish", "--yes", "--to", site, "--show", "files"])).json.ok).toBe(true);
  expect((got.pop()!.body as { show: string[] }).show).toEqual(["people", "limits", "notes", "files"]);
  expect((await stet(["publish", "--yes", "--to", site, "--show", "all"])).json.error.message).toContain("--show");
});

test("the person sees the terms before something is sent, also with --yes", async () => {
  const line = `By sending you accept the terms: ${site}/terms`;
  for (const a of [["publish"], ["share", "--for", "Buyer Ltd"]]) {
    const no = await stet([...a, "--to", site]);
    expect([no.json.sent, no.json.terms, no.err.includes(line)]).toEqual([false, `${site}/terms`, true]);
    answer = Response.json({ ok: false, code: "older_request", error: "x" }, { status: 409 }); // also when the server says no
    expect((await stet([...a, "--yes", "--to", site])).err).toContain(line);
    answer = undefined;
    const yes = await stet([...a, "--yes", "--to", site]);
    expect([yes.json.ok, yes.json.terms, yes.err.includes(line)]).toEqual([true, `${site}/terms`, true]);
  }
  got.length = 0;
});

test("--no-contact: the contact address is not on the page, and the list says that the server gets it", async () => {
  const contact = bot.cert.operator.contact!;
  const r = await stet(["publish", "--to", site, "--no-contact"]);
  expect([JSON.stringify(r.json.everybody).includes(contact), JSON.stringify(r.json.server_only).includes(contact)]).toEqual([false, true]);
  expect((await stet(["publish", "--yes", "--to", site, "--no-contact"])).json.ok).toBe(true);
  const doc = got.pop()!;
  expect(checkPageRequest(doc, { site, now: new Date() }).ok).toBe(true);
  expect(doc.body).toMatchObject({ hide: ["contact"] });
  // The files have the address in them.
  expect((await stet(["publish", "--yes", "--to", site, "--no-contact", "--show", "files"])).json.error.message).toContain("--no-contact");
  expect((await stet(["share", "--for", "x", "--yes", "--to", site, "--no-contact"])).json.error.message).toContain("--no-contact");
  expect(got).toEqual([]);
});

test("a link: the server gets no name, no closed field and no key", async () => {
  const r = await stet(["share", "--for", "Buyer Ltd", "--reveal", "all", "--yes", "--to", site]);
  const sent = JSON.stringify(got.pop());
  expect(sent).not.toMatch(/Buyer|disclosures/);
  expect(sent).not.toContain(r.json.link.split("#")[1]);
  expect(existsSync(join(bot.root, ".stet/agent/links.json"))).toBe(true);
  expect((await stet(["share", "--for", "x", "--days", "91", "--yes", "--to", site])).json.error.message).toContain("1 to 90");
  expect((await stet(["share", "--for", "x", "--reveal", "operator.name", "--yes", "--to", site])).json.error.message).toContain("closed: operator.responsible_person");
  expect(got).toEqual([]);
});

test("a no of the server has its reason; a page that is no page server is named", async () => {
  answer = Response.json({ ok: false, code: "not_authorized", error: "the file does not name this key" }, { status: 403 });
  expect((await stet(["links", "--to", site])).json.error).toEqual({ code: "PAGE_REFUSED", message: "the file does not name this key", reason: "not_authorized" });
  answer = new Response("<html>", { status: 200 });
  expect((await stet(["links", "--to", site])).json.error.reason).toBe("not_a_page_server");
  // A redirect is not followed: the request would go to somebody else.
  const before = got.length;
  answer = new Response(null, { status: 307, headers: { location: `${site}/other` } });
  expect((await stet(["links", "--to", site])).json.error.reason).toBe("not_reached");
  expect(got.length).toBe(before + 1);
  answer = undefined;
});

test("a certificate from before 0.27 that hides a field: the owner reads a warning before it goes out", async () => {
  const f = join(bot.root, ".stet/agent/request.json");
  const err = async (args: string[]) => {
    const p = Bun.spawn([process.execPath, join(import.meta.dir, "../src/cli.ts"), ...args], { cwd: bot.root, env: { ...process.env, STET_STATE_DIR: join(tmp, "state") } as Record<string, string>, stdin: "ignore", stdout: "ignore", stderr: "pipe" });
    const t = await new Response(p.stderr).text();
    await p.exited;
    return t;
  };
  expect(await err(["page", "domain"])).toContain("nothing here shows which version");
  writeFileSync(f, JSON.stringify(bot.request));
  expect(await err(["page", "domain"])).toBe("");
  const old = join(tmp, "old.json");
  writeFileSync(old, JSON.stringify(bot.oldSerial()));
  expect(await err(["page", "domain", "--cert", old])).toContain("was made from the request, with its hidden fields");
  writeFileSync(join(tmp, "d.json"), JSON.stringify(bot.disclosures()));
  expect(await err(["agent", "present", "--cert", old, "--disclosures", join(tmp, "d.json"), "--out", join(tmp, "p.json")])).toContain("Make a new certificate");
});
