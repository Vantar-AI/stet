import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { callFile, prepareFolder } from "./engine";
import { sha } from "../../../src/keys";

/** Where the folder of an agent lives. `run`: one caller at a time for one agent, over all copies of the agent. */
export interface Store {
  run<T>(agent: string, fn: (root: string) => T): Promise<T>;
  /** The agent that this call was checked for. Undefined: Stet did not check it. */
  agentOf(callKey: string): Promise<string | undefined>;
  close(): Promise<void>;
}

/**
 * Stet keeps a mark of the newest log line outside the folder and finds it by the key. Agents can share a key, and a
 * transaction can be rolled back, so each copy has its own place for that mark. `fn` must not be async.
 */
export function withState<T>(dir: string, fn: () => T): T {
  const before = process.env.STET_STATE_DIR;
  process.env.STET_STATE_DIR = dir;
  try {
    const out = fn();
    if (out instanceof Promise) throw new Error("Stet: the work on the folder must not be async");
    return out;
  } finally {
    if (before === undefined) delete process.env.STET_STATE_DIR;
    else process.env.STET_STATE_DIR = before;
  }
}

/** One caller at a time in this process. */
export class Queue {
  private last = new Map<string, Promise<unknown>>();
  async run<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const p = (this.last.get(key) ?? Promise.resolve()).catch(() => {}).then(fn);
    this.last.set(key, p);
    try {
      return await p;
    } finally {
      if (this.last.get(key) === p) this.last.delete(key);
    }
  }
}

/** For development on one computer: a plain folder. */
export function folderStore(dir: string, keyPem: string): Store {
  const base = resolve(dir);
  const state = join(base, ".state"); // for development: who deletes the folder starts again
  const q = new Queue();
  const nameOf = (agent: string) => `${agent.replace(/[^a-z0-9.-]+/gi, "_").slice(0, 80)}-${sha(agent).slice(0, 8)}`;
  return {
    run: (agent, fn) =>
      q.run(agent, async () => {
        const root = join(base, nameOf(agent));
        mkdirSync(root, { recursive: true });
        // eve loads the policy and the hook as separate modules: the name is on the disk, not in memory.
        if (!existsSync(join(root, "agent.txt"))) writeFileSync(join(root, "agent.txt"), agent);
        return withState(join(state, nameOf(agent)), () => {
          prepareFolder(root, keyPem);
          return fn(root);
        });
      }),
    async agentOf(callKey) {
      if (!existsSync(base)) return undefined;
      for (const n of readdirSync(base)) if (existsSync(join(base, n, callFile(callKey)))) return readFileSync(join(base, n, "agent.txt"), "utf8");
      return undefined;
    },
    close: async () => {},
  };
}
