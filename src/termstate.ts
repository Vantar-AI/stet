// Terminal agent-state reporting with OSC 7501 (the "Program Status Protocol" of the Rex terminal by Superlogical).
// The format below comes from public write-ups, not an official spec. So the code is defensive:
// it only writes to a TTY, never to piped or JSON output, drops fields it cannot encode safely,
// and keeps every sequence under the 4096-byte limit. It never queries the terminal (a query
// reads from the TTY and can hang), so Rex is detected from the environment only.
import { writeSync } from "node:fs";

export type TermStateName = "idle" | "working" | "blocked" | "done" | "error" | "clear";
export type BlockedKind = "permission" | "question" | "auth";

export interface TermStateInput {
  state: TermStateName;
  kind?: BlockedKind; // only with blocked
  msg?: string; // plain text, base64-encoded on the wire
  progress?: number; // 0..100, only with working
  id?: string; // hierarchical path like build/test
  title?: string; // plain text, base64-encoded on the wire
}

export const MAX_SEQUENCE_BYTES = 4096;
const STATES: readonly TermStateName[] = ["idle", "working", "blocked", "done", "error", "clear"];
const KINDS: readonly BlockedKind[] = ["permission", "question", "auth"];
const ID_RE = /^[A-Za-z0-9._-]{1,64}(\/[A-Za-z0-9._-]{1,64}){0,7}$/;
const PREFIX = "\x1b]7501;";
const ST = "\x1b\\";

// C0 controls, DEL and C1 controls: never inside msg or title (the terminal rejects them).
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const clean = (s: string) => s.replace(CONTROL_RE, " ").replace(/\s+/g, " ").trim();
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");

/** Builds one OSC 7501 sequence. Invalid optional fields are dropped; an unknown state throws. */
export function buildSequence(input: TermStateInput, app = "stet"): string {
  if (!STATES.includes(input.state)) throw new Error(`unknown terminal state: ${String(input.state)}`);
  const fields: string[] = [`state=${input.state}`];
  if (input.state === "blocked" && input.kind && KINDS.includes(input.kind)) fields.push(`kind=${input.kind}`);
  if (/^[a-z0-9._-]{1,32}$/.test(app)) fields.push(`app=${app}`);
  if (input.state === "working" && typeof input.progress === "number" && Number.isFinite(input.progress)) {
    fields.push(`progress=${Math.min(100, Math.max(0, Math.round(input.progress)))}`);
  }
  if (input.id && ID_RE.test(input.id)) fields.push(`id=${input.id}`);
  if (input.title) {
    const t = clean(input.title);
    if (t) fields.push(`title=${b64(Array.from(t).slice(0, 200).join(""))}`);
  }
  const head = PREFIX + fields.join(":");
  const msg = input.msg ? clean(input.msg) : "";
  if (!msg) return head + ST;
  // Cut the message (by code point, never inside a UTF-8 character) until the whole sequence fits.
  let chars = Array.from(msg);
  const size = (c: string[]) => Buffer.byteLength(head + ":msg=" + b64(c.join("")) + ST, "utf8");
  if (size(chars) >= MAX_SEQUENCE_BYTES) {
    // Largest n where the first n characters plus "…" still fit (n = 0 always fits: the head is small).
    const fits = (n: number) => size([...chars.slice(0, n), "…"]) < MAX_SEQUENCE_BYTES;
    let lo = 0;
    let hi = chars.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (fits(mid)) lo = mid;
      else hi = mid - 1;
    }
    chars = [...chars.slice(0, lo), "…"];
  }
  return chars.length ? `${head}:msg=${b64(chars.join(""))}${ST}` : head + ST;
}

export interface GateInput {
  flag?: boolean; // --term-state
  json?: boolean; // --json
  env?: Record<string, string | undefined>;
  stdoutIsTTY?: boolean;
  stderrIsTTY?: boolean;
}

/**
 * Rex markers from public write-ups (flaviocopes.com/rex): Rex sets TERM=xterm-rex (once its terminfo
 * is installed) and REX_SERVER / REX_BLOCK in every shell it starts.
 */
export function looksLikeRex(env: Record<string, string | undefined>): boolean {
  return env.TERM === "xterm-rex" || !!env.REX_SERVER;
}

/** Emit only when: both stdout and stderr are a TTY, not --json, not STET_TERM_STATE=0, and opted in or inside Rex. */
export function termStateEnabled(g: GateInput): boolean {
  const env = g.env ?? {};
  if (env.STET_TERM_STATE === "0") return false;
  if (g.json === true) return false;
  if (!g.stdoutIsTTY || !g.stderrIsTTY) return false;
  return g.flag === true || env.STET_TERM_STATE === "1" || looksLikeRex(env);
}

export interface TermStateSink {
  write(s: string): void;
}

/** Writes states to one sink. Remembers whether a final state was sent, so an exit can clear a stale one. */
export class TermStateReporter {
  private open = false;
  constructor(private readonly sink: TermStateSink | null, private readonly id?: string) {}

  get enabled(): boolean {
    return this.sink !== null;
  }

  emit(input: TermStateInput): void {
    if (!this.sink) return;
    try {
      this.sink.write(buildSequence({ id: this.id, ...input }));
      this.open = input.state === "working" || input.state === "blocked" || input.state === "idle";
    } catch {
      // A terminal state is a hint: it must never break the command.
    }
  }

  /** On exit: clear a working/blocked/idle state that no final state replaced. */
  clearIfOpen(): void {
    if (this.open) this.emit({ state: "clear" });
  }
}

const noop = new TermStateReporter(null);

/** The reporter for this process: stderr, synchronous writes. Clears on exit and on SIGINT/SIGTERM. */
export function processReporter(opts: { flag?: boolean; json?: boolean }): TermStateReporter {
  const on = termStateEnabled({
    flag: opts.flag,
    json: opts.json,
    env: process.env,
    stdoutIsTTY: !!process.stdout.isTTY,
    stderrIsTTY: !!process.stderr.isTTY,
  });
  if (!on) return noop;
  const r = new TermStateReporter({ write: (s) => void writeSync(2, s) });
  process.on("exit", () => r.clearIfOpen());
  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    process.on(sig, () => {
      r.clearIfOpen();
      process.exit(sig === "SIGINT" ? 130 : 143);
    });
  }
  return r;
}
