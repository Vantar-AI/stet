// Is this command line a person's stop, and what is wrong with its spelling? (since 0.24)
// A stop is never refused or skipped because of a typo: cli.ts stops every folder in `roots` first and then
// reports `problems` with exit 2. Everything here is about words only; killswitch.ts does the stop.
import { KNOWN_FLAGS, NO_VALUE_FLAGS, suggestFlag } from "./flags";

/** The commands of the CLI. `stet search act stop` is a search. A command that is missing here stops too much, never too little. */
export const COMMANDS: ReadonlySet<string> = new Set([
  "act", "agent", "answers", "attest", "behave", "brief", "check", "deal", "evidence", "fetch", "gateway", "get", "help", "init", "issuer", "keys", "mandate", "mcp", "page", "payee",
  "person", "pin", "publish", "ready", "receipts", "renew", "report", "search", "sign", "sources", "value", "version", "witness",
]);
const OTHER_ACT = new Set(["check", "record", "approve", "request", "resume"]);

/** Not a stop (stopRequest), but maybe meant as one: `act STOP`, `act stop=now`, `act --root stop`. Then the command says so. */
export function missedStop(cmd: string | undefined, sub: string | undefined, argv: string[]): boolean {
  return /stop/i.test(cmd ?? "") || (cmd === "act" && !OTHER_ACT.has(sub ?? "") && argv.some((a) => /stop/i.test(a)));
}

export interface StopRequest {
  roots: string[]; // as given; empty: the current folder
  reason?: string;
  json: boolean;
  helpOnly: boolean; // `stet act stop --help` and nothing else: the only form that does not stop
  problems: string[];
}

/**
 * Where `act` and `stop` stand when `argv` is a stop: the word act and after it the word stop, whatever flags are
 * around them. A word right after a flag may be its value (`loose`); nobody has to know which flags take one: a flag that
 * is missing in NO_VALUE_FLAGS makes a stop too many (exit 2), never one that does not happen. No stop: another
 * subcommand is there (act check --action stop), or another command (search act stop).
 */
function findStop(argv: string[]): { act: number; stop: number } | undefined {
  const word = (i: number) => !argv[i]!.startsWith("--");
  const loose = (i: number) => i > 0 && argv[i - 1]!.startsWith("--") && !argv[i - 1]!.includes("=") && !NO_VALUE_FLAGS.has(argv[i - 1]!.slice(2));
  const at = argv.map((_, i) => i).filter(word);
  const command = at.find((i) => !loose(i) && COMMANDS.has(argv[i]!));
  if (command !== undefined && argv[command] !== "act") return undefined;
  const act = command ?? at.find((i) => argv[i] === "act");
  if (act === undefined) return undefined;
  const after = at.filter((i) => i > act);
  const sub = after.find((i) => !loose(i) && (argv[i] === "stop" || OTHER_ACT.has(argv[i]!)));
  if (sub !== undefined) return argv[sub] === "stop" ? { act, stop: sub } : undefined;
  const stop = after.find((i) => argv[i] === "stop");
  return stop === undefined || after.some((i) => i < stop && OTHER_ACT.has(argv[i]!)) ? undefined : { act, stop };
}

/** The stop that `argv` asks for, or undefined when it is another command. */
export function stopRequest(argv: string[]): StopRequest | undefined {
  if (argv[0] === "--help" || argv[0] === "--version") return undefined;
  const found = findStop(argv);
  if (!found) return undefined;
  const isCommand = (i: number) => i === found.act || i === found.stop;
  const words: string[] = [];
  const flags: { k: string; v?: string }[] = [];
  const problems: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!a.startsWith("--")) {
      if (!isCommand(i)) words.push(a);
      continue;
    }
    const eq = a.indexOf("=");
    const k = eq < 0 ? a.slice(2) : a.slice(2, eq);
    const next = argv[i + 1];
    if (eq >= 0) flags.push({ k, v: a.slice(eq + 1) });
    else if (next === undefined || next.startsWith("--") || NO_VALUE_FLAGS.has(k) || isCommand(i + 1)) {
      flags.push({ k });
      if (NO_VALUE_FLAGS.has(k) && isCommand(i + 1)) problems.push(`${a} belongs after the command`);
    } else flags.push({ k, v: argv[++i]! });
  }
  const roots: string[] = [];
  let reason: string | undefined;
  const seen = new Set<string>();
  for (const { k, v } of flags) {
    const known = KNOWN_FLAGS.has(k);
    const like = known ? undefined : suggestFlag(k);
    if ((k === "root" || like === "root") && v) roots.push(v);
    if (k === "reason" && v !== undefined) reason ??= v;
    if (seen.has(k)) problems.push(`--${k} is given twice`);
    seen.add(k);
    if (!known) problems.push(`--${k} is not a flag${like ? ` (did you mean --${like}?)` : ""}`);
    else if (k === "help" || k === "version") problems.push(`--${k} is ignored here`);
    else if (NO_VALUE_FLAGS.has(k) ? v !== undefined && !/^(true|1)$/.test(v) : !v) problems.push(NO_VALUE_FLAGS.has(k) ? `--${k} takes no value` : `--${k} needs a value`);
    else if (k === "since" || k === "after" || (k === "mode" && v !== "verified" && v !== "annotate")) problems.push(`--${k} is not for stet act stop`);
  }
  for (const w of words) problems.push(`the word ${JSON.stringify(w)} is not part of the command (put a reason with spaces in quotes: --reason "...")`);
  return { roots, reason, json: seen.has("json"), helpOnly: argv.length === 3 && found.stop === 1 && argv[2] === "--help", problems };
}
