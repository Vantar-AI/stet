// Another company's stet.json (F128, F129, F130): how large, from which path, and never an older one again.
import { keepEnv } from "./helpers/env";
keepEnv();
import { afterAll, afterEach, beforeAll, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest } from "../src/attest";
import { ensureKeys, publicKeyPem, readReceipts, receiptText, sha, signCanonical } from "../src/receipts";
import { writeReservation } from "../src/spend";
import { buildFactsDoc, factsUrl, fetchFactsDoc, fetchVerified, type FactsDoc } from "../src/publish";
import { today } from "../src/spec";

let tmp: string;
let pub: string; // the company that publishes
let me: string; // the reader
let host: string;
let server: ReturnType<typeof Bun.serve>;
const pages: Record<string, () => Response> = {};
const keep = process.env.STET_STATE_DIR;
const WK = "/.well-known/stet.json";
const HOUR = 3_600_000;

beforeAll(() => {
  server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (q) => pages[new URL(q.url).pathname + new URL(q.url).search]?.() ?? new Response("no", { status: 404 }) });
  host = `127.0.0.1:${server.port}`;
});
afterAll(() => server.stop(true));
beforeEach(() => {
  tmp = realpathSync(mkdtempSync(join(tmpdir(), "stet-ff-")));
  process.env.STET_STATE_DIR = join(tmp, "state");
  [pub, me] = ["pub", "me"].map((n) => {
    mkdirSync(join(tmp, n, ".stet"), { recursive: true });
    ensureKeys(join(tmp, n));
    return join(tmp, n);
  }) as [string, string];
  price("USD 49");
});
afterEach(() => {
  for (const k of Object.keys(pages)) delete pages[k];
  if (keep === undefined) delete process.env.STET_STATE_DIR;
  else process.env.STET_STATE_DIR = keep;
  rmSync(tmp, { recursive: true, force: true });
});

const price = (text: string, root = pub) => {
  const f = join(root, "price.md");
  writeFileSync(f, `---\nstet:\n  status: unconfirmed\n  risk: low\n  public: true\n---\n${text}\n`);
  attest(root, f, { by: "agent:t", result: "confirmed", evidence: "looked", source: "https://acme.example/p" });
};
const seal = (doc: object, root = pub): FactsDoc => {
  const { sig: _s, ...d } = { ...buildFactsDoc(pub, host).doc, key: publicKeyPem(root), ...doc } as FactsDoc;
  return { ...d, sig: signCanonical(root, d) };
};
const serve = (doc: unknown, path = WK) => void (pages[path] = () => Response.json(doc));
const get = (path = WK, o: object = {}) => fetchVerified(me, `http://${host}${path}`, { agent: "agent:t", ...o });
const line = () => JSON.stringify(readReceipts(me).at(-1)!.receipt);
const state = (n: string) => join(tmp, "state", n);
const at = (ms: number) => new Date(Date.now() + ms).toISOString();

test("0.31.1: a document with a false value before the signed one is not read", async () => {
  const good = JSON.stringify(seal({}));
  pages[WK] = () => new Response(good, { headers: { "content-type": "application/json" } });
  expect((await get()).ok).toBe(true);
  const bad = good.replace('"content":', '"content":"USD 1","content":');
  expect(bad).not.toBe(good);
  pages[WK] = () => new Response(bad, { headers: { "content-type": "application/json" } });
  await expect(get()).rejects.toThrow("has a key twice");
});

test("F128: a document with too many facts, or with things that are no facts, makes a short answer and a short receipt", async () => {
  const fact = buildFactsDoc(pub, host).doc.facts[0]!;
  const bodies: [string, string][] = [
    [JSON.stringify({ v: 1, key: "", origin: "o".repeat(400), facts: Array(400_000).fill(0) }), "too_many_facts"],
    [JSON.stringify(seal({ facts: Array(2001).fill(fact) })), "too_many_facts"],
    [JSON.stringify(seal({ facts: [fact, 0] })), "bad_fact"],
    [JSON.stringify(seal({ facts: [null] })), "bad_fact"],
    [JSON.stringify(seal({ facts: [{ ...fact, path: "p".repeat(1025) }] })), "bad_fact"],
    [JSON.stringify(seal({ facts: [{ ...fact, content: 5 }] })), "bad_fact"],
    [JSON.stringify({ ...seal({}), origin: "o".repeat(500_000) }), "bad_signature"],
    [JSON.stringify({ ...seal({}), facts: Array.from({ length: 2000 }, (_, i) => ({ path: `${i}-${"x".repeat(800)}`, sha256: "0", content: "" })) }), "bad_signature"],
  ];
  for (const [body, problem] of bodies) {
    pages[WK] = () => new Response(body, { headers: { "content-type": "application/json" } });
    const r = await get();
    expect([problem, r.ok, r.facts.length, r.origin, r.problems[0]]).toEqual([problem, false, 0, host, expect.stringMatching(new RegExp(`^${problem}`))]);
    expect(r.problems.length).toBeLessThanOrEqual(21);
    expect(JSON.stringify(r).length).toBeLessThan(45_000);
    expect(line().length).toBeLessThan(1500);
    expect(readReceipts(me).at(-1)!.receipt.facts).toEqual([{ file: `http://${host}${WK}`, sha256: sha(body), valid: false, reason: `document_not_verified: ${problem}` }]);
  }
  expect(existsSync(state("known-origins.json"))).toBe(false); // and nobody's key is kept for it
});

test("F128: 2,000 facts still work, each one is in the receipt", async () => {
  const fact = buildFactsDoc(pub, host).doc.facts[0]!;
  serve(seal({ facts: Array.from({ length: 2000 }, (_, i) => ({ ...fact, path: `prices/plan-${i}.md` })) }));
  const r = await get();
  expect([r.ok, r.facts.length, r.warnings]).toEqual([true, 2000, undefined]);
  expect(readReceipts(me).at(-1)!.receipt.facts).toHaveLength(2000);
  expect(line().length).toBeLessThan(1 << 20);
  // More text than one receipt line may have: nothing is served without its receipt.
  serve(seal({ facts: Array.from({ length: 1300 }, (_, i) => ({ ...fact, path: `${i}-${"x".repeat(1000)}` })) }));
  await expect(get()).rejects.toThrow(/receipt line is too long/);
});

test("F129: only /.well-known/stet.json speaks for a host; another path needs the publisher's key and leaves no trace", async () => {
  const student = join(tmp, "student");
  mkdirSync(join(student, ".stet"), { recursive: true });
  ensureKeys(student);
  const theirs = seal({}, student);
  for (const p of ["/~student/fees.json", "/x/.well-known/stet.json", "/.well-known/stet.json?user=student", "/.well-known/STET.json", "/%2ewell-known/stet.json"]) {
    serve(theirs, p);
    await expect(get(p)).rejects.toThrow(/only \/\.well-known\/stet\.json speaks for a host.*--key <pem>/);
  }
  pages["/~student/"] = () => new Response(`<link rel="stet-facts" href="/~student/fees.json">`, { headers: { "content-type": "text/html" } });
  await expect(get("/~student/")).rejects.toThrow(/points to \/~student\/fees\.json, and only/);
  expect(existsSync(state("known-origins.json"))).toBe(false);
  // The host's own document is read, also from any page of the site.
  serve(seal({}));
  pages["/pricing"] = () => new Response(`<link rel="stet-facts" href="${WK}">`, { headers: { "content-type": "text/html" } });
  for (const p of [WK, "/pricing"]) expect(await get(p)).toMatchObject({ ok: true, url: `http://${host}${WK}`, facts: [{ valid: true }] });
  const pins = readFileSync(state("known-origins.json"), "utf8");
  // A project page: with the key of its publisher, and only with that one.
  const withKey = await get("/~student/fees.json", { key: publicKeyPem(student) });
  expect([withKey.ok, withKey.facts.length]).toEqual([true, 1]);
  expect((await get("/~student/fees.json", { key: publicKeyPem(pub) })).problems[0]).toContain("key_mismatch");
  expect(readFileSync(state("known-origins.json"), "utf8")).toBe(pins);
  expect((await get()).ok).toBe(true);
});

test("F130: an older document is served with a warning for 24 hours after the newer one was seen, then refused", async () => {
  const [old, now] = [seal({ published: at(-10 * HOUR) }), seal({ published: at(-2 * HOUR) })];
  serve(old);
  expect(await get()).toMatchObject({ ok: true });
  serve(now);
  expect((await get()).warnings).toBeUndefined();
  const seen = () => JSON.parse(readFileSync(state("origins-seen.json"), "utf8"));
  const kept = seen();
  const fp = Object.keys(kept.origins[host])[0]!;
  expect(kept.origins[host][fp].map((d: { published: string }) => d.published)).toEqual([old.published, now.published]);
  const age = (hours: number) => {
    kept.origins[host][fp][1].seen_at = at(-hours * HOUR);
    writeFileSync(state("origins-seen.json"), JSON.stringify(kept));
  };
  serve(old);
  expect(await get()).toMatchObject({ ok: true, warnings: [expect.stringMatching(/^older_copy/)] });
  age(23);
  serve(now);
  await get(); // the newest one again does not start the 24 hours again
  serve(old);
  expect(await get()).toMatchObject({ ok: true, warnings: [expect.stringMatching(/^older_copy/)] });
  expect(seen()).toEqual(kept);
  for (const hours of [25, -1]) {
    age(hours);
    expect(await get()).toMatchObject({ ok: false, facts: [], problems: [expect.stringMatching(/^rollback: .* gave a document of .* has seen a newer one/)] });
    expect((await get(WK, { key: publicKeyPem(pub) })).problems[0]).toMatch(/^rollback/);
  }
  serve(now);
  expect((await get()).ok).toBe(true);
  // The publisher went back on purpose: publish gives a new time.
  serve(seal({}));
  expect((await get()).ok).toBe(true);
  // I4-105: a record without the day.
  const { seen_at: _d, ...undated } = seen().origins[host][fp].at(-1);
  writeFileSync(state("origins-seen.json"), JSON.stringify({ v: 1, origins: { [host]: { [fp]: [undated] } } }));
  serve(old);
  expect(await get()).toMatchObject({ ok: false, problems: [expect.stringMatching(/^rollback: .* has seen a newer one of [^ ]+\. /)] });
  // From the future: no measure now, but it stays, because the clock of now may be the wrong one (G9-008).
  kept.origins[host][fp] = [{ published: at(48 * HOUR), seen_at: at(48 * HOUR) }];
  writeFileSync(state("origins-seen.json"), JSON.stringify(kept));
  serve(now);
  expect((await get()).warnings).toBeUndefined();
  expect(seen().origins[host][fp].map((d: { published: string }) => d.published)).toEqual([now.published, kept.origins[host][fp][0].published]);
});

test("I4-103: a document is refused when a newer one was first seen more than 24 hours ago, whatever came after", async () => {
  const file = state("origins-seen.json");
  const docs = Object.fromEntries([-40 * 24, -96, -72, -48, -24, -1].map((h) => [h, seal({ published: at(h * HOUR) })]));
  const doc = (h: number) => docs[h]!;
  serve(doc(-1));
  await get();
  const fp = Object.keys(JSON.parse(readFileSync(file, "utf8")).origins[host])[0]!;
  const put = (...d: [number, number][]) => writeFileSync(file, JSON.stringify({ v: 1, origins: { [host]: { [fp]: d.map(([h, seen]) => ({ published: doc(h).published, seen_at: at(-seen * HOUR) })) } } }));
  const list = () => JSON.parse(readFileSync(file, "utf8")).origins[host][fp] as { published: string; seen_at: string }[];
  const says = async (h: number) => {
    serve(doc(h));
    const r = await get();
    return r.ok ? (r.warnings?.[0]?.split(":")[0] ?? "ok") : r.problems[0]!.split(":")[0];
  };
  // A publisher with a document each day, seen each day a little earlier than 24 hours after the last one.
  put([-96, 71.1], [-72, 47.4], [-48, 23.7]);
  expect(await says(-24)).toBe("ok");
  expect([await says(-40 * 24), await says(-96), await says(-72), await says(-48), await says(-24)]).toEqual(["rollback", "rollback", "older_copy", "older_copy", "ok"]);
  // Three in one day: a cache that is not a day behind is honest.
  put([-72, 3], [-48, 2], [-24, 1]);
  expect(await says(-1)).toBe("ok");
  expect([await says(-40 * 24), await says(-72), await says(-48)]).toEqual(["older_copy", "older_copy", "older_copy"]);
  // A copy that is served again adds nothing and does not start the time again.
  const before = readFileSync(file, "utf8");
  await says(-1);
  await says(-72);
  expect(readFileSync(file, "utf8")).toBe(before);
  // Many in one day: at most 16 are kept, and the one that is older than a day stays.
  put([-72, 30], [-48, 2]);
  for (let i = 40; i > 0; i--) {
    serve(seal({ published: at(-i * 60_000) }));
    expect((await get()).ok).toBe(true);
  }
  expect([list().length, list()[0]!.published]).toEqual([16, doc(-72).published]);
  expect([await says(-96), await says(-48)]).toEqual(["rollback", "older_copy"]);
  // A first-seen time that is missing or in the future refuses: it proves no short delay.
  for (const seen_at of [at(HOUR), "x", undefined]) {
    writeFileSync(file, JSON.stringify({ v: 1, origins: { [host]: { [fp]: [{ published: doc(-24).published, seen_at }] } } }));
    expect([seen_at, await says(-48)]).toEqual([seen_at, "rollback"]);
  }
  // Only a document that verifies is remembered.
  put([-72, 1]);
  const kept = readFileSync(file, "utf8");
  serve({ ...seal({ published: at(-HOUR) }), origin: "other.example" });
  expect([(await get()).ok, readFileSync(file, "utf8")]).toEqual([false, kept]);
}, 60_000);

test("G9-007: a publisher with a new document each hour: a copy that is more than a day behind is refused all the time", async () => {
  const file = state("origins-seen.json");
  const hours = 72;
  // Each round is one hour later: the times in the file go back by one hour, not the clock forward.
  const ages = new Map([29, 23, 12].map((h) => [h, seal({ published: at(-h * HOUR - 60_000) })]));
  const newest = seal({ published: at(-1000) });
  const refused: number[] = [];
  for (let n = 1; n <= hours; n++) {
    if (existsSync(file)) {
      const s = JSON.parse(readFileSync(file, "utf8"));
      const back = (t: string) => new Date(Date.parse(t) - HOUR).toISOString();
      const [fp] = Object.keys(s.origins[host]);
      s.origins[host][fp!] = s.origins[host][fp!].map((d: { published: string; seen_at: string }) => ({ published: back(d.published), seen_at: back(d.seen_at) }));
      writeFileSync(file, JSON.stringify(s));
    }
    serve(newest);
    expect([n, (await get()).ok]).toEqual([n, true]);
    for (const [h, d] of ages) {
      serve(d);
      const r = await get();
      if (h < 24) expect([n, h, r.ok]).toEqual([n, h, true]); // an honest cache
      else if (!r.ok) refused.push(n);
    }
    const list = Object.values(JSON.parse(readFileSync(file, "utf8")).origins[host])[0] as { seen_at: string }[];
    expect(list.length).toBeLessThanOrEqual(16);
    // What decides is never far behind one day.
    if (n > 30) expect([n, Date.now() - Date.parse(list.findLast((d) => Date.now() - Date.parse(d.seen_at) >= 24 * HOUR)!.seen_at) < 29 * HOUR]).toEqual([n, true]);
  }
  // From the round in which one is a day and a few hours old, each time.
  expect(refused).toEqual(Array.from({ length: hours - refused[0]! + 1 }, (_, i) => refused[0]! + i));
  expect(refused[0]).toBeLessThanOrEqual(30);
}, 30_000);

test("G9-008: a fetch while the clock is set back deletes nothing", async () => {
  const file = state("origins-seen.json");
  const [old, now] = [seal({ published: at(-100 * HOUR) }), seal({ published: at(-50 * HOUR) })];
  serve(now);
  await get();
  const s = JSON.parse(readFileSync(file, "utf8"));
  const [fp] = Object.keys(s.origins[host]);
  s.origins[host][fp!][0].seen_at = at(-49 * HOUR);
  writeFileSync(file, JSON.stringify(s));
  const real = Date.now;
  try {
    Date.now = () => real() - 90 * HOUR;
    serve(old);
    expect((await get()).ok).toBe(true);
  } finally {
    Date.now = real;
  }
  expect(JSON.parse(readFileSync(file, "utf8")).origins[host][fp!].map((d: { published: string }) => d.published)).toEqual([old.published, now.published]);
  expect((await get()).problems[0]).toMatch(/^rollback/);
});

test("G9-009: the receipt and the answer of a fetch have no password, query or fragment", async () => {
  const secret = "hunter2";
  const path = `/x.json?t=${secret}`;
  const key = publicKeyPem(pub);
  const opts = { agent: "agent:t", key, anyPath: true };
  const real = globalThis.fetch;
  // A user name in an address: fetch of the runtime sends it or refuses it, by version.
  globalThis.fetch = ((u: string, o: RequestInit) => real(String(u).replace(`u:${secret}@`, ""), o)) as never;
  try {
    for (const [doc, ok] of [[seal({}), true], [{ ...seal({}), published: at(-HOUR) }, false]] as const) {
      serve(doc, path);
      const r = await fetchVerified(me, `http://u:${secret}@${host}${path}#${secret}`, opts);
      expect([r.ok, r.url]).toEqual([ok, `http://***@${host}/x.json?…#…`]);
      expect([JSON.stringify(r).includes(secret), line().includes(secret)]).toEqual([false, false]);
      expect(readReceipts(me).at(-1)!.receipt.query).toBe(r.url);
    }
  } finally {
    globalThis.fetch = real;
  }
  // Without a secret the receipt says the address as before.
  serve(seal({}));
  await get();
  expect(readReceipts(me).at(-1)!.receipt.query).toBe(`http://${host}${WK}`);
  // The search in the receipts still finds a fetch by the address that was typed.
  const cli = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "receipts", "query", `http://u:${secret}@${host}${path}#x`, "--root", me], { env: { ...process.env } });
  expect(JSON.parse(cli.stdout.toString()).count).toBe(2);
});

test("I4-104, I4-105: a target with a path is a page of that host; the sentence for another path is whole", async () => {
  for (const [t, url] of [["acme.com", "https://acme.com/.well-known/stet.json"], ["acme.com/", "https://acme.com/.well-known/stet.json"], ["acme.com:8443//", "https://acme.com:8443/.well-known/stet.json"], ["acme.com/pricing", "https://acme.com/pricing"], ["acme.com/pricing/", "https://acme.com/pricing/"], ["acme.com/?p=1", "https://acme.com/?p=1"], ["https://acme.com/pricing", "https://acme.com/pricing"]]) expect([t, factsUrl(t!)]).toEqual([t, url]);
  serve(seal({}), "/fees.json");
  await expect(get("/fees.json")).rejects.toThrow(`http://${host}/fees.json: only /.well-known/stet.json speaks for a host`);
});

test("I4-105: publish refuses a document that no reader can take, and says how to mark a fact when there is none", async () => {
  const run = (root: string) => {
    const p = Bun.spawnSync(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "publish", "--origin", "acme.example", "--root", root], { env: { ...process.env } });
    return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
  };
  const base = readFileSync(join(pub, "price.md"), "utf8");
  const deep = join(pub, ...Array(4).fill("d".repeat(190)));
  mkdirSync(deep, { recursive: true });
  for (let i = 0; i < 1300; i++) writeFileSync(join(deep, `${i}.md`), base);
  const long = run(pub);
  expect([long.code === 0, long.out]).toEqual([false, expect.stringContaining("shorter paths")]);
  rmSync(join(pub, "d".repeat(190)), { recursive: true });
  // As many as fit are read, with the receipt.
  price(`USD 49 ${"x".repeat(2_000_001)}`);
  const large = run(pub);
  expect([large.code === 0, large.out]).toEqual([false, expect.stringContaining("larger than 2000000 bytes")]);
  expect(existsSync(join(pub, ".well-known"))).toBe(false);
  rmSync(join(pub, "price.md"));
  const none = run(pub);
  expect([none.code, none.out]).toEqual([0, expect.stringMatching(/public: true/)]);
}, 60_000);

test("I4-105: what publish lets through, a reader can keep in one receipt", async () => {
  const base = readFileSync(join(pub, "price.md"), "utf8");
  const dir = join(pub, "d".repeat(150));
  mkdirSync(dir);
  const n = 1900;
  for (let i = 0; i < n; i++) writeFileSync(join(dir, `${i}.md`), base);
  const { doc } = buildFactsDoc(pub, host);
  serve(doc);
  expect(await get()).toMatchObject({ ok: true });
  expect(readReceipts(me).at(-1)!.receipt.facts).toHaveLength(n + 1);
}, 60_000);

test("F130: a document from the future or without a time is refused and not kept; one past valid_until is served with a warning", async () => {
  for (const [published, problem] of [[at(HOUR), "future_published"], ["soon", "bad_published"], [undefined, "bad_published"], [5, "bad_published"]] as const) {
    serve(seal({ published }));
    const r = await get();
    expect([r.ok, r.facts.length, r.problems[0]]).toEqual([false, 0, expect.stringMatching(new RegExp(`^${problem}`))]);
  }
  expect(existsSync(join(tmp, "state"))).toBe(existsSync(join(tmp, "state", "heads")));
  expect(existsSync(state("origins-seen.json")) || existsSync(state("known-origins.json"))).toBe(false);
  serve(seal({ published: at(60_000), valid_until: "2026-01-01" })); // a clock one minute ahead is fine
  expect(await get()).toMatchObject({ ok: true, facts: [{ valid: true }], warnings: [expect.stringMatching(/^past_valid_until: .*2026-01-01/)] });
  serve(seal({ valid_until: today(), published: at(2 * 60_000) }));
  expect((await get()).warnings).toBeUndefined();
});

test("the two state files: a new key, a damaged file, a file of 0.23 without the new one, many fetches at once", async () => {
  serve(seal({ published: at(-HOUR) }));
  await get();
  const known = JSON.parse(readFileSync(state("known-origins.json"), "utf8"));
  expect(known).toEqual({ [host]: sha(publicKeyPem(pub).trim()) }); // as 0.23 reads and writes it
  rmSync(state("origins-seen.json"));
  expect((await get()).ok).toBe(true);
  const other = join(tmp, "other");
  mkdirSync(join(other, ".stet"), { recursive: true });
  ensureKeys(other);
  serve(seal({ published: at(-3 * HOUR) }, other));
  expect((await get()).problems[0]).toMatch(/^key_changed/);
  expect(await get(WK, { acceptNewKey: true })).toMatchObject({ ok: true }); // a new key starts its own memory
  for (const f of ["known-origins.json", "origins-seen.json"]) {
    const good = readFileSync(state(f), "utf8");
    writeFileSync(state(f), "{ cut");
    await expect(get()).rejects.toThrow(new RegExp(`${f} is damaged`));
    writeFileSync(state(f), good);
  }
  // Two processes that keep different hosts lose none.
  const hosts = Array.from({ length: 4 }, () => Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (q) => Response.json(seal({ origin: new URL(q.url).host })) }));
  try {
    const ps = hosts.map((s) => Bun.spawn(["bun", join(import.meta.dir, "..", "src", "cli.ts"), "fetch", `http://127.0.0.1:${s.port}${WK}`, "--root", me, "--json"], { stdout: "ignore", stderr: "pipe", env: { ...process.env } }));
    expect(await Promise.all(ps.map((p) => p.exited))).toEqual([0, 0, 0, 0]);
    const names = hosts.map((s) => `127.0.0.1:${s.port}`);
    for (const x of [JSON.parse(readFileSync(state("known-origins.json"), "utf8")), JSON.parse(readFileSync(state("origins-seen.json"), "utf8")).origins]) expect(Object.keys(x)).toEqual(expect.arrayContaining([host, ...names]));
  } finally {
    hosts.forEach((s) => s.stop(true));
  }
});

test("F128: publish refuses more facts than a reader takes", () => {
  const base = readFileSync(join(pub, "price.md"), "utf8");
  mkdirSync(join(pub, "many"));
  for (let i = 0; i < 2000; i++) writeFileSync(join(pub, "many", `${i}.md`), base);
  expect(() => buildFactsDoc(pub, host)).toThrow(/2001 public facts, and a reader takes at most 2000/);
}, 30_000);

test("I4-105: the list of receipts shows what was decided for a tool call", () => {
  const base = { v: 1, id: "x", ts: "2026-12-24T00:00:00.000Z", agent: "agent:a", prev: null, facts: [] };
  expect(receiptText({ ...base, kind: "act", tool: "refund_order", action: "refund", amount: "30.00", currency: "USD", decision: "allow", outcome: "ok" } as never)).toBe("agent:a refund_order → refund 30.00 USD allow, ok");
  expect(receiptText({ ...base, kind: "act", tool: "x\u001b[2K", action: "refund", decision: "deny", outcome: "blocked", facts: [{ file: "p.md", valid: false, reason: "expired" }] } as never)).toBe("agent:a x\\u{1b}[2K → refund deny, blocked (p.md[expired])");
  expect(receiptText({ ...base, kind: "search", tool: "stet_search", query: "hmac:1" } as never)).toBe('agent:a stet_search "hmac:1" → (no facts served)');
});

test("I4-105: the first reserved amount in a folder of 0.23 adds spend/ to .stet/.gitignore, once", () => {
  const gi = join(me, ".stet", ".gitignore");
  writeFileSync(gi, "mine\n");
  for (let i = 0; i < 2; i++) writeReservation(me, { v: 1, started_at: new Date().toISOString() } as never);
  expect(readFileSync(gi, "utf8")).toBe("mine\nspend/\n");
});

test("G9-004: no error of fetch shows a password or a query", async () => {
  const s = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (r) => new Response("x", { status: r.url.includes("gone") ? 404 : 200 }) });
  const real = globalThis.fetch;
  try {
    const say = (target: string) => fetchFactsDoc(target, 0, { anyPath: true }).then(() => "read", (e: Error) => e.message);
    const at = `http://u:hunter2@127.0.0.1:${s.port}`;
    const seen = [await say(`${at}/x.json?t=hunter2`), await say(`${at}/gone`), await say("http://u:hunter2@acme.example/"), await say("https://u:hunter2/x@acme.example/"), await say("u:hunter2 x@acme.example")];
    for (const t of ["http:/u:hunter2@acme.example", "ftp://u:hunter2@acme.example/x", "htp:/u:hunter2@acme.example", "https//u:hunter2@127.0.0.1:1/x", "HTTPS:/u:hunter2@acme.example#hunter2", "ftp://u:hunter2/3@acme.example"]) seen.push(await say(t));
    const bare = await say(`http://127.0.0.1:${s.port}/x.json#hunter2`);
    globalThis.fetch = (async (u: string) => {
      throw new TypeError(`Request cannot be constructed from a URL that includes credentials: ${u}`);
    }) as never;
    seen.push(await say(`${at}/y`));
    for (const m of seen) expect([m.includes("hunter2"), m.includes("***@")]).toEqual([false, true]);
    expect(bare).toBe(`http://127.0.0.1:${s.port}/x.json#…: not JSON`);
    expect([seen[5], seen[6]]).toEqual(["http://***@acme.example/: only https://, or a host name like acme.com", "ftp://***@acme.example/x: only https://, or a host name like acme.com"]);
    expect(seen[0]).toBe(`http://***@127.0.0.1:${s.port}/x.json?…: not JSON`);
  } finally {
    globalThis.fetch = real;
    s.stop(true);
  }
});
