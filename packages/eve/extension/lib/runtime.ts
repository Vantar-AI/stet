import { folderStore, postgresStore, type Store } from "../../vendor/engine.mjs";

let store: Promise<Store> | undefined;

function signingKey(): string {
  const v = process.env.STET_KEY?.trim();
  if (!v) throw new Error("STET_KEY is not set. Run: npx @stetdev/eve init");
  return v.includes("BEGIN") ? v.replaceAll("\\n", "\n") : Buffer.from(v, "base64").toString("utf8");
}

const databaseUrl = () => process.env.STET_DATABASE_URL ?? process.env.DATABASE_URL ?? process.env.POSTGRES_URL;

export const poolOptions = (url: string) => ({ connectionString: url, max: 5, connectionTimeoutMillis: 10_000, idleTimeoutMillis: 10_000, query_timeout: 20_000 });

async function open(): Promise<Store> {
  const key = signingKey();
  const url = databaseUrl();
  if (url) {
    const { Pool } = await import("pg");
    const pool = new Pool(poolOptions(url));
    pool.on("error", () => {}); // an idle connection that the server closed: the next call opens a new one
    return postgresStore(pool as never, key);
  }
  const dir = process.env.STET_DIR;
  // eve sets EVE_DEV for eve dev and eve eval. eve start reads .env.local too, so STET_DIR alone does not say "a test".
  if (!dir || process.env.EVE_DEV !== "1") {
    throw new Error("no database: set STET_DATABASE_URL (or DATABASE_URL). Without it each copy of the agent would have its own daily limit. The folder STET_DIR is only for eve dev and eve eval");
  }
  return folderStore(dir, key);
}

/** One store per process. A start that failed is tried again at the next call. */
export function getStore(): Promise<Store> {
  return (store ??= open().catch((error) => {
    store = undefined;
    throw error;
  }));
}

export const callKeyOf = (sessionId: string, callId: string): string => JSON.stringify([sessionId, callId]);

// eve can ask the policy twice before a call starts (code mode). Only this process can know that nothing ran between the
// two: the policy notes that a call is free, and the hook takes the note away when the call starts. The two are separate
// copies of this file, so the notes are on globalThis. After a crash, or a few seconds, there is no note: then the call
// may have run.
const NOTE_MS = 5000;
const NOTES = Symbol.for("@stetdev/eve:free-calls");
const notes = (): Map<string, number> => ((globalThis as Record<symbol, unknown>)[NOTES] ??= new Map<string, number>()) as Map<string, number>;

export function isFree(callKey: string): void {
  const n = notes();
  for (const [k, at] of n) if (Date.now() - at > NOTE_MS) n.delete(k);
  n.set(callKey, Date.now());
}
/** Take the note away. True: this process said "free" a moment ago, and the call did not start since. */
export const takeNote = (callKey: string): boolean => {
  const at = notes().get(callKey);
  notes().delete(callKey);
  return at !== undefined && Math.abs(Date.now() - at) <= NOTE_MS;
};
