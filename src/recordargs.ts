// The flags of stet act record (since 0.24). The call ran already, so its receipt is written with what is known: a flag
// that is empty, has no value, is unknown, has a wrong form or is given twice with two values is left out, the output names it, and the exit code is 1.
// Only a command without --action, --agent or --decision is refused (exit 2): it never wrote a receipt, for any call.
import { DECISIONS, OUTCOMES, UNKNOWN_ACTION } from "./act";
import { AMOUNT_RE, CURRENCY_RE } from "./bounds";
import { flagValueProblem, KNOWN_FLAGS, suggestFlag } from "./flags";
import { defaultIssuer } from "./scitt";
import { AGENT_RE } from "./onbehalf";
import { RESERVATION_ID } from "./spend";

type Flags = Record<string, string | boolean>;
const HEX = /^[0-9a-f]{64}$/;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

/** Clean `flags` in place. Returns what was ignored, or undefined when a needed flag is missing (the caller refuses). */
export function tidyRecordFlags(flags: Flags, differ: string[]): string[] | undefined {
  const odd = Object.keys(flags).filter((k) => !KNOWN_FLAGS.has(k));
  const given = (k: string) => k in flags || odd.some((u) => suggestFlag(u) === k);
  if (!["action", "agent", "decision"].every(given)) return undefined;
  const outcomeGiven = given("outcome");
  const notes: string[] = [];
  const drop = (k: string, why: string) => {
    notes.push(`--${k} ${why}`);
    delete flags[k];
  };
  // Two values: nobody knows which one is true, so none is (a first `--outcome blocked` must not hide a payment).
  // A misspelled flag beside the right one (`--outcom ok --outcome blocked`) is the same case.
  const twins = odd.map((u) => [suggestFlag(u), flags[u]] as const).filter(([k, v]) => k && ["action", "agent", "decision", "outcome", "amount", "currency", "for"].includes(k) && k in flags && flags[k] !== v);
  for (const k of new Set([...differ, ...twins.map(([k]) => k!)])) drop(k, `is given twice with different values${k === "reservation" ? ": the reserved amount stays and counts" : ""}`);
  for (const k of odd) if (k in flags) drop(k, `is not a flag${suggestFlag(k) ? ` (did you mean --${suggestFlag(k)}?)` : ""}`);
  for (const k of Object.keys(flags)) {
    const p = flagValueProblem(k, flags[k]!);
    if (p) drop(k, p);
    else if (k === "help" || k === "version" || k === "since" || k === "after") drop(k, "is not for stet act record");
  }
  const form = (k: string, ok: (v: string) => boolean, why: string) => {
    if (typeof flags[k] === "string" && !ok(flags[k] as string)) drop(k, why);
  };
  form("mode", (v) => v === "verified" || v === "annotate", "must be verified or annotate");
  form("decision", (v) => (DECISIONS as string[]).includes(v), `must be one of ${DECISIONS.join(", ")}`);
  form("outcome", (v) => (OUTCOMES as string[]).includes(v), `must be one of ${OUTCOMES.join(", ")}`);
  form("amount", (v) => AMOUNT_RE.test(v), "must be a decimal like 480.00");
  form("currency", (v) => CURRENCY_RE.test(v), "must be an ISO 4217 code like USD");
  if (("amount" in flags) !== ("currency" in flags)) drop("amount" in flags ? "amount" : "currency", "is not in the receipt: --amount and --currency go together. No daily limit counts this call");
  for (const k of ["args-sha256", "result-sha256"]) form(k, (v) => HEX.test(v), "must be a sha256 hex digest");
  form("approved-by", (v) => /^person:.+/.test(v), "must be person:<email>");
  form("started-at", (v) => ISO_UTC.test(v) && !Number.isNaN(Date.parse(v)), "must be an ISO time in UTC");
  form("reservation", (v) => RESERVATION_ID.test(v), "is not a reservation id: the reserved amount stays and counts");
  // What is not known never looks like an allowed call that ended well.
  if (!("action" in flags)) notes.push(`the action is not known: the receipt says ${(flags.action = UNKNOWN_ACTION)}`);
  if (!("agent" in flags)) notes.push(`the agent is not known: the receipt says ${(flags.agent = defaultIssuer(String(flags.root ?? "."), undefined) ?? (process.env.STET_AGENT || "unknown"))}`);
  if (!("decision" in flags)) notes.push(`the decision is not known: the receipt says ${(flags.decision = "ask")}, so verify reports a call that no person approved`);
  if (outcomeGiven && !("outcome" in flags)) notes.push(`the outcome is not known: the receipt says ${(flags.outcome = "unknown")}`);
  form("for", (v) => AGENT_RE.test(v), "must be agent:<domain>/<name>");
  form("for", (v) => v !== flags.agent, "is the agent itself");
  if ("for-request" in flags && !("for" in flags)) drop("for-request", "needs --for agent:<domain>/<name>");
  return notes;
}
