import { pinWarning } from "./anchor";
import { loadPeople } from "./people";
// Maps `stet check` / `stet renew` results to a terminal state, and the small `stet check --watch` loop.
import { check, type Finding } from "./check";
import { loadConfig } from "./config";
import type { RenewTask } from "./renew";
import { scan, type FactFile } from "./scan";
import type { TermStateInput } from "./termstate";

const who = (owner?: string) => owner ?? "a person";
const more = (n: number) => (n > 1 ? ` (+${n - 1} more)` : "");

/** done: no errors · blocked (auth): the only errors are facts waiting for a person's signature · error: anything else. */
export function checkState(files: FactFile[], findings: Finding[]): TermStateInput {
  const errors = findings.filter((f) => f.level === "error");
  if (!errors.length) return { state: "done", msg: `${files.length} facts, no errors` };
  if (errors.every((f) => f.code === "NEEDS_SIGN")) {
    const first = errors[0]!;
    const owner = files.find((f) => f.path === first.file)?.cert?.owner;
    return { state: "blocked", kind: "auth", msg: `${first.file}: ${who(owner)} must sign${more(errors.length)}` };
  }
  const first = errors.find((f) => f.code !== "NEEDS_SIGN")!;
  return { state: "error", msg: `${errors.length} error${errors.length > 1 ? "s" : ""}: ${first.code} ${first.file}` };
}

/** done: nothing to renew, or work for the agent (the queue is the result) · blocked (auth): only signatures are missing. */
export function renewState(tasks: RenewTask[]): TermStateInput {
  if (!tasks.length) return { state: "done", msg: "nothing to renew" };
  if (tasks.every((t) => t.why === "needs_sign")) {
    return { state: "blocked", kind: "auth", msg: `${tasks[0]!.file}: ${who(tasks[0]!.owner)} must sign${more(tasks.length)}` };
  }
  return { state: "done", msg: `${tasks.length} fact${tasks.length > 1 ? "s" : ""} to re-check` };
}

export interface CheckRound {
  ok: boolean;
  state: TermStateInput;
  errors: string[]; // "CODE file" per error finding, sorted: the part a change is detected on
}

export function checkRound(root: string): CheckRound {
  const cfg = loadConfig(root);
  const files = scan(root);
  const findings = check(files, { expiringDays: cfg.expiring_days, people: loadPeople(root) !== null, unpinned: pinWarning(root) });
  const errors = findings.filter((f) => f.level === "error").map((f) => `${f.code} ${f.file}`).sort();
  return { ok: errors.length === 0, state: checkState(files, findings), errors };
}

export interface WatchOptions {
  intervalMs: number;
  onRound: (round: CheckRound, changed: boolean) => void;
  round?: (root: string) => CheckRound;
  sleep?: (ms: number) => Promise<void>;
  maxRounds?: number; // tests only
}

/** Re-runs the check until it has no errors. Returns true when everything is valid (false only when maxRounds ran out). */
export async function watchUntilValid(root: string, o: WatchOptions): Promise<boolean> {
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const run = o.round ?? checkRound;
  let last: string | undefined;
  for (let i = 0; o.maxRounds === undefined || i < o.maxRounds; i++) {
    const r = run(root);
    const key = JSON.stringify(r.errors);
    o.onRound(r, key !== last);
    last = key;
    if (r.ok) return true;
    await sleep(o.intervalMs);
  }
  return false;
}
