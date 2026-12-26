// One folder per agent, shared by all copies of the agent through Postgres.
// A transaction with an advisory lock: take the lock, bring the local copy up to date, run the Stet code on it, write
// back what changed, commit. The answer goes out only after the commit. On any error the local copy is thrown away.
// The signing key is never written to the database.
import { createHash, createPublicKey } from "node:crypto";
import { appendFileSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { privateKeyFromPem } from "../../../src/keys";
import { callFile, withKeys } from "./engine";
import { Queue, type Store, withState } from "./store";

/** What this file needs from `pg`: a Pool, or a Client of a pool. */
export interface PgPool {
  connect(): Promise<PgClient>;
  end(): Promise<void>;
}
export interface PgClient {
  query(text: string, values?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
  release(err?: Error | boolean): void;
  on(event: "error", fn: (e: Error) => void): unknown;
  removeListener(event: "error", fn: (e: Error) => void): unknown;
}

// key: which signing key wrote this log. lines: how many receipts there are. at: the time of the last write, in ms.
// floor: deleted files are forgotten up to this version. A copy that is older reads everything again.
export const SCHEMA = [
  "create table if not exists stet_eve_agents (agent text primary key, ver bigint not null, floor bigint not null default 0, key text not null, lines bigint not null default 0, at bigint not null default 0)",
  "create table if not exists stet_eve_files (agent text not null, path text not null, content text, ver bigint not null, primary key (agent, path))",
  "create index if not exists stet_eve_files_ver on stet_eve_files (agent, ver)",
  "create index if not exists stet_eve_files_path on stet_eve_files (path)",
  "create table if not exists stet_eve_lines (agent text not null, path text not null, n integer not null, line text not null, ver bigint not null, primary key (agent, path, n))",
  "create index if not exists stet_eve_lines_ver on stet_eve_lines (agent, ver)",
];

interface Local {
  dir: string; // root and the state of this copy
  root: string;
  ver: number;
  files: Map<string, string>; // path -> hash of the content
  logs: Map<string, { lines: number; bytes: number }>;
}

const FORGET_EVERY = 500;
const lineCount = (l: Local) => [...l.logs.values()].reduce((n, x) => n + x.lines, 0);

/** The Stet code reads when a held amount was written from the time of its file: the same in all copies. */
function setTime(path: string, file: string, text: string): void {
  if (!path.startsWith(".stet/spend/")) return;
  const at = new Date((JSON.parse(text) as { started_at: string }).started_at);
  utimesSync(file, at, at);
}

const hash = (s: string) => createHash("sha256").update(s).digest("base64");
const MAX_CLOCK_MS = 500;
const MAX_WAIT_MS = 3000;
const isEndedMark = (p: string) => p.startsWith(".stet/eve/ended/"); // empty, and never changed
const isLog = (p: string) => /^\.stet\/receipts\/[^/]+\.jsonl$/.test(p);
// Never in the database: the keys, and files that mean something on one computer only.
const isLocal = (p: string) => p.startsWith(".stet/keys/") || /(^|\/)(\.lock|lock|\.tmp-[^/]*|[^/]*\.lock|[^/]*\.tmp)$/.test(p);

function walk(root: string, dir = root, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const f = join(dir, e.name);
    if (e.isDirectory()) walk(root, f, out);
    else if (e.isFile()) out.push(relative(root, f).split(sep).join("/"));
    else throw new Error(`Stet: ${f} is not a normal file`);
  }
  return out;
}

const safePath = (p: string) => {
  if (!/^\.stet[./]/.test(p) || p.split("/").some((x) => x === "" || x === "." || x === "..") || p.includes("\\") || isLocal(p)) throw new Error("Stet: the database has a file name that Stet does not write");
  return p;
};

export function postgresStore(pool: PgPool, keyPem: string, o: { lockTimeoutMs?: number } = {}): Store {
  const q = new Queue();
  const locals = new Map<string, Local>();
  let ready: Promise<void> | undefined;

  const keyId = hash(createPublicKey(privateKeyFromPem(keyPem, { allowP256: false })).export({ type: "spki", format: "pem" }).toString());
  // A connection in use that breaks sends an "error" event. Without a listener it would end the whole process. The query
  // that waits gets the error too.
  const quiet = () => {};
  const connect = async () => {
    const c = await pool.connect();
    c.on("error", quiet);
    return c;
  };
  const release = (c: PgClient, bad?: Error) => {
    c.removeListener("error", quiet);
    c.release(bad);
  };
  const dropAll = () => {
    for (const a of [...locals.keys()]) drop(a);
  };
  process.once("exit", dropAll);

  const setup = () =>
    (ready ??= (async () => {
      const c = await connect();
      let bad: Error | undefined;
      try {
        // Two copies can start at once: "create if not exists" is not safe for that without a lock.
        await c.query("begin isolation level read committed");
        await c.query("select pg_advisory_xact_lock(7823461, 1)");
        const { rows } = await c.query("select to_regclass('stet_eve_lines_ver') as t");
        if (!rows[0]?.t) for (const s of SCHEMA) await c.query(s);
        await c.query("commit");
      } catch (e) {
        bad = e as Error;
        throw e;
      } finally {
        release(c, bad);
      }
    })().catch((e) => {
      ready = undefined;
      throw e;
    }));

  const fresh = (): Local => {
    const dir = mkdtempSync(join(tmpdir(), "stet-eve-"));
    const root = join(dir, "log");
    mkdirSync(root);
    return { dir, root, ver: 0, files: new Map(), logs: new Map() };
  };

  async function pull(c: PgClient, agent: string, l: Local, ver: number): Promise<void> {
    if (l.ver === ver) return;
    const files = await c.query("select path, content from stet_eve_files where agent = $1 and ver > $2", [agent, l.ver]);
    for (const r of files.rows) {
      const p = safePath(String(r.path));
      const f = join(l.root, p);
      if (r.content === null) {
        if (existsSync(f)) unlinkSync(f);
        l.files.delete(p);
      } else {
        mkdirSync(dirname(f), { recursive: true });
        writeFileSync(f, String(r.content), { mode: 0o600 });
        setTime(p, f, String(r.content));
        l.files.set(p, hash(String(r.content)));
      }
    }
    const lines = await c.query("select path, n, line from stet_eve_lines where agent = $1 and ver > $2 order by path, n", [agent, l.ver]);
    const add = new Map<string, string[]>();
    for (const r of lines.rows) {
      const p = safePath(String(r.path));
      const list = add.get(p) ?? [];
      if (Number(r.n) !== (l.logs.get(p)?.lines ?? 0) + list.length) throw new Error("Stet: a line of the receipt log is missing in the database");
      list.push(String(r.line));
      add.set(p, list);
    }
    for (const [p, list] of add) {
      const text = `${list.join("\n")}\n`;
      mkdirSync(dirname(join(l.root, p)), { recursive: true });
      appendFileSync(join(l.root, p), text, { mode: 0o600 });
      const had = l.logs.get(p) ?? { lines: 0, bytes: 0 };
      l.logs.set(p, { lines: had.lines + list.length, bytes: had.bytes + Buffer.byteLength(text) });
    }
    l.ver = ver;
  }

  /** All that this copy knows must still be on its disk: a cleaner of old temporary files is not Stet, and what it removed is not over. */
  function whole(l: Local): boolean {
    const size = (p: string) => statSync(join(l.root, p), { throwIfNoEntry: false })?.size;
    if (size(".stet/keys/public.pem") === undefined) return false;
    for (const p of l.files.keys()) if (size(p) === undefined) return false;
    for (const [p, log] of l.logs) if (size(p) !== log.bytes) return false;
    return true;
  }

  async function push(c: PgClient, agent: string, l: Local, latest: number): Promise<void> {
    const ver = l.ver + 1;
    let changed = false;
    const seen = new Set<string>();
    for (const p of walk(l.root)) {
      if (isLocal(p)) continue;
      safePath(p);
      const f = join(l.root, p);
      if (isLog(p)) {
        const had = l.logs.get(p) ?? { lines: 0, bytes: 0 };
        const size = statSync(f).size;
        if (size === had.bytes) continue;
        if (size < had.bytes) throw new Error("Stet: the receipt log became shorter");
        const buf = Buffer.alloc(size - had.bytes);
        const fd = openSync(f, "r");
        try {
          readSync(fd, buf, 0, buf.length, had.bytes);
        } finally {
          closeSync(fd);
        }
        const text = buf.toString("utf8");
        if (!text.endsWith("\n")) throw new Error("Stet: the receipt log ends in the middle of a line");
        const list = text.slice(0, -1).split("\n");
        for (const [i, line] of list.entries()) await c.query("insert into stet_eve_lines (agent, path, n, line, ver) values ($1, $2, $3, $4, $5)", [agent, p, had.lines + i, line, ver]);
        l.logs.set(p, { lines: had.lines + list.length, bytes: size });
        changed = true;
      } else {
        seen.add(p);
        if (isEndedMark(p) && l.files.has(p)) continue;
        const text = readFileSync(f, "utf8");
        setTime(p, f, text);
        const h = hash(text);
        if (l.files.get(p) === h) continue;
        await c.query("insert into stet_eve_files (agent, path, content, ver) values ($1, $2, $3, $4) on conflict (agent, path) do update set content = excluded.content, ver = excluded.ver", [agent, p, text, ver]);
        l.files.set(p, h);
        changed = true;
      }
    }
    for (const p of [...l.files.keys()]) {
      if (seen.has(p)) continue;
      await c.query("update stet_eve_files set content = null, ver = $3 where agent = $1 and path = $2", [agent, p, ver]);
      l.files.delete(p);
      changed = true;
    }
    if (!changed) return;
    await c.query("update stet_eve_agents set ver = $2, lines = $3, at = $4 where agent = $1", [agent, ver, lineCount(l), Math.trunc(Math.min(Date.now(), latest))]);
    if (ver % FORGET_EVERY === 0 && ver > FORGET_EVERY) {
      const floor = ver - FORGET_EVERY;
      await c.query("delete from stet_eve_files where agent = $1 and content is null and ver <= $2", [agent, floor]);
      await c.query("update stet_eve_agents set floor = $2 where agent = $1", [agent, floor]);
    }
    l.ver = ver;
  }

  return {
    run: (agent, fn) =>
      q.run(agent, async () => {
        await setup();
        const c = await connect();
        let bad: Error | undefined;
        try {
          await c.query("begin isolation level read committed");
          // A copy that freezes while it holds the lock must not stop the others for long.
          const [asked, asked0] = [Date.now(), performance.now()];
          const set = await c.query("select set_config('lock_timeout', $1, true), set_config('idle_in_transaction_session_timeout', '15000', true), extract(epoch from clock_timestamp()) * 1000 as now", [String(Math.trunc(o.lockTimeoutMs ?? 10_000))]);
          const now = Number(set.rows[0]?.now);
          if (!(asked - MAX_CLOCK_MS < now && now < Date.now() + MAX_CLOCK_MS)) throw new Error(`Stet: the clock of this computer and the clock of the database differ by ${Math.round((asked - now) / 1000)} s. The order of payments would be wrong`);
          await c.query("insert into stet_eve_agents (agent, ver, key) values ($1, 0, $2) on conflict do nothing", [agent, keyId]);
          const { rows } = await c.query("select ver, floor, key, lines, at from stet_eve_agents where agent = $1 for update", [agent]);
          const ver = Number(rows[0]?.ver);
          if (!Number.isSafeInteger(ver)) throw new Error("Stet: the database gave no version");
          if (rows[0]?.key !== keyId) throw new Error("Stet: STET_KEY is not the key that this log was started with");
          // Small differences: what this copy writes must be later than what the last one wrote.
          const at = Number(rows[0]?.at);
          for (const from = performance.now(); Date.now() <= at; ) {
            if (performance.now() - from > MAX_WAIT_MS) throw new Error("Stet: the clock of this computer went back");
            await new Promise((done) => setTimeout(done, Math.min(at - Date.now() + 1, 100)));
          }
          let l = locals.get(agent);
          // The database is older than this copy (it was restored or emptied), or much newer: read it from the start.
          if (l && (l.ver > ver || l.ver < Number(rows[0]?.floor) || !whole(l))) {
            drop(agent);
            l = undefined;
          }
          if (!l) locals.set(agent, (l = fresh()));
          await pull(c, agent, l, ver);
          if (lineCount(l) !== Number(rows[0]?.lines)) throw new Error("Stet: the newest lines of the receipt log are missing in the database");
          const { root, dir } = l;
          const out = withState(join(dir, "state"), () => withKeys(root, keyPem, () => fn(root)));
          await push(c, agent, l, now + (performance.now() - asked0) + MAX_CLOCK_MS);
          await c.query("commit");
          return out;
        } catch (e) {
          bad = e as Error;
          drop(agent);
          await c.query("rollback").catch(() => {});
          throw e;
        } finally {
          release(c, bad);
        }
      }),
    async agentOf(callKey) {
      await setup();
      const c = await connect();
      let bad: Error | undefined;
      try {
        const { rows } = await c.query("select agent from stet_eve_files where path = $1 and content is not null", [callFile(callKey)]);
        return rows[0] === undefined ? undefined : String(rows[0].agent);
      } catch (e) {
        bad = e as Error;
        throw e;
      } finally {
        release(c, bad);
      }
    },
    async close() {
      dropAll();
      process.removeListener("exit", dropAll);
      await pool.end();
    },
  };

  function drop(agent: string): void {
    const l = locals.get(agent);
    locals.delete(agent);
    if (l) rmSync(l.dir, { recursive: true, force: true });
  }
}
