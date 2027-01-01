// Every flag the CLI reads. An unknown flag fails with exit 2, so a typo (--stirct) cannot turn a check off.
// test/flags.test.ts fails when cli.ts reads a flag that is missing here.
export const KNOWN_FLAGS: ReadonlySet<string> = new Set([
  "accept", // agent verify, act check, gateway (since 0.29)
  "accept-new-key",
  "action",
  "adapter",
  "after", // receipts export --format ocsf
  "agent",
  "agents-file",
  "alg",
  "all",
  "allow-self-declared", // act check, gateway (since 0.24)
  "amount",
  "approval",
  "approvals-dir",
  "approved-by",
  "asked-at", // act check (since 0.28)
  "args",
  "args-file",
  "args-sha256",
  "attest-policy",
  "audit",
  "auditor",
  "status", // issuer keygen --status (since 0.20)
  "autonomy",
  "bind-code",
  "binding",
  "build",
  "build-file",
  "by",
  "cancel-grace",
  "canonical",
  "cancel-received", // deal verify (since 0.24)
  "cert",
  "certs",
  "checks",
  "confirm", // person leave, person replace (since 0.25)
  "contact",
  "csv",
  "currency",
  "days",
  "decision",
  "disclosures",
  "disclosures-out",
  "domain",
  "draft", // deal offer (since 0.24)
  "drill-max-age", // report --audit (since 0.24)
  "enforce",
  "evidence",
  "evidence-keys",
  "executor-key",
  "expires",
  "expect-revoked", // agent drill --revocation (since 0.24)
  "fetch",
  "file",
  "for",
  "for-cert",
  "act",
  "for-request",
  "format",
  "framework",
  "from",
  "gateway-key",
  "head",
  "header",
  "headers",
  "help",
  "hide",
  "hide-unmapped",
  "host",
  "html",
  "id",
  "import",
  "inference-policy",
  "interval",
  "issuer",
  "issuing",
  "json",
  "jurisdiction",
  "key",
  "key-id",
  "key-storage",
  "kind",
  "kinds",
  "left-out", // issuer registry verify (since 0.24)
  "future-lines", // issuer registry verify (since 0.24)
  "vouch-lines", // issuer refresh-status (since 0.24)
  "head-file", // issuer refresh-status (since 0.24)
  "level",
  "license",
  "limit",
  "listen",
  "listen-token",
  "log",
  "mandate",
  "mandate-file",
  "mandate-format",
  "mandate-not-checked",
  "mandate-uri",
  "manifest",
  "max",
  "max-sessions",
  "mode",
  "model",
  "name",
  "next-update",
  "no-password", // person keygen (since 0.25)
  "no-receipt",
  "nonce",
  "nonce-dir",
  "not-after",
  "note",
  "observe",
  "offline",
  "online",
  "operator",
  "origin",
  "out",
  "outcome",
  "owner",
  "password", // person keygen (since 0.25)
  "peer-certs",
  "principal",
  "prompts",
  "provider",
  "pub",
  "purpose",
  "quote",
  "reason",
  "rebuild-from-log",
  "receipt-key",
  "receipts",
  "receipts-uri",
  "record",
  "record-nonce",
  "registration-id",
  "registry",
  "repeat",
  "replace",
  "report-uri",
  "requester",
  "reservation", // act record (since 0.24)
  "reserve", // act check (since 0.24)
  "renew", // agent start (since 0.29)
  "changed", // agent start --renew (since 0.29)
  "require-presence",
  "responsible",
  "result",
  "result-file",
  "result-sha256",
  "reveal",
  "revocation", // agent drill (since 0.24)
  "revoked",
  "risk",
  "role",
  "root",
  "root-key",
  "root-pub",
  "root-sign-cmd",
  "sample",
  "seed",
  "session-idle",
  "sign-cmd", // sign, mandate sign, act approve (since 0.25)
  "since", // receipts export --format ocsf
  "skip-uncertified",
  "local-sources", // sources, renew --sources (since 0.24)
  "source",
  "sources",
  "started-at",
  "state",
  "stats",
  "status-max-age",
  "strict",
  "subject",
  "summary",
  "system",
  "target",
  "tee",
  "term-state",
  "terms",
  "timeout",
  "to",
  "tool",
  "trust-extra-root",
  "trust-local-keys",
  "ttl",
  "unkeyed",
  "upstream-cmd",
  "upstream-url",
  "url",
  "valid-from",
  "valid-until",
  "value",
  "variants",
  "version",
  "watch",
  "wba-key",
  "witness",
  "witness-head",
  "witness-head-max-age",
  "witness-key",
  "witness-max-bytes",
  "witness-min-entries",
  "witness-pub",
  "amount-actions", // mandate new
  "show", // page publish (since 0.27)
  "yes", // page publish, share, withdraw (since 0.27)
  "no-contact", // page publish (since 0.27)
  "answers-draft", // report --audit (since 0.26)
  "answers", // ready, agent verify, report --audit (since 0.26)
  "auditors", // whose signed answers count as independent (since 0.26)
  "lang",
  "ledger", // report --audit: payments against receipts (since 0.26)
  "ledger-args",
  "ledger-days",
  "map", // which column is what, for --ledger
  "model-cmd", // answers draft (since 0.26)
  "paper", // report --audit (since 0.26)
  "questions", // agent verify, report --audit (since 0.26)
  "require", // agent verify: the rule of a buyer (since 0.26)
  "rule", // ready, report --audit (since 0.26)
  "approval-over", // mandate new (since 0.26)
  "approval-sum-by", // mandate new (since 0.28)
  "once-by", // mandate new (since 0.28)
  "first-time-by", // mandate new (since 0.32)
  "approval-days", // mandate new (since 0.32)
  "args-dir", // act replay (since 0.32)
  "against", // act replay (since 0.32)
  "max-calls", // mandate new (since 0.32)
  "approver",
  "max-per-action",
  "max-per-day",
  "list", // payee (since 0.32)
  "until", // payee add (since 0.32)
  "accept-unsigned", // payee add, remove, sign (since 0.32)
]);

/**
 * Commands whose exit code is a decision that a script acts on (exit 0 = good). For them --help and --version are never
 * exit 0 (`stet agent verify "$CERT"` with CERT=--help), and an empty operand or flag value is refused, not left out
 * (since 0.24). test/cli-help-stop.test.ts fails when a command of the help is neither here nor in its list of others.
 */
export const DECISION_COMMANDS = [
  "check",
  "ready",
  "report",
  "sources",
  "value",
  "fetch",
  "page open",
  "receipts verify",
  "receipts compare",
  "receipts verify-proof",
  "mandate verify",
  "behave run",
  "behave import",
  "behave verify",
  "deal verify",
  "act check",
  "act record",
  "act replay",
  "agent verify",
  "agent check",
  "agent show",
  "agent diff",
  "agent drill",
  "evidence verify",
  "issuer registry",
] as const;

/** Flags that are a switch: they take no value. The others need one. test/flag-values.test.ts compares this with cli.ts. */
export const NO_VALUE_FLAGS: ReadonlySet<string> = new Set([
  "accept-unsigned", // payee (since 0.32)
  "accept-new-key", "all", "allow-self-declared", "audit", "bind-code", "binding", "canonical", "changed", "expect-revoked", "headers", "help", "hide-unmapped",
  "issuing", "json", "local-sources", "mandate-not-checked", "no-password", "no-receipt", "observe", "offline", "online", "password", "questions", "rebuild-from-log", "record-nonce", "renew", "replace",
  "require-presence", "reserve", "revocation", "skip-uncertified", "sources", "stats", "status", "strict", "term-state",
  "no-contact", "trust-local-keys", "unkeyed", "version", "watch", "yes",
]);
/** A value, or none: `agent diff --enforce` is `--enforce material`. */
export const OPTIONAL_VALUE_FLAGS: ReadonlySet<string> = new Set(["enforce"]);

/** What is wrong with the value of a known flag, as parsed (true: no value). `--key $K` without quotes loses it in silence. */
export function flagValueProblem(k: string, v: string | boolean): string | undefined {
  if (NO_VALUE_FLAGS.has(k)) return v === true ? undefined : "takes no value";
  if (v === "") return "is empty";
  return v === true && !OPTIONAL_VALUE_FLAGS.has(k) ? "needs a value" : undefined;
}
export function flagValueProblems(flags: Record<string, string | boolean>): string[] {
  return Object.keys(flags).flatMap((k) => {
    const p = KNOWN_FLAGS.has(k) ? flagValueProblem(k, flags[k]!) : undefined;
    return p ? [`--${k} ${p}`] : [];
  });
}

/** The known flag closest to `k` (edit distance 2 or less), for the error message. */
export function suggestFlag(k: string): string | undefined {
  let best: string | undefined;
  let bestD = 3;
  for (const f of KNOWN_FLAGS) {
    const d = distance(k, f);
    if (d < bestD) [best, bestD] = [f, d];
  }
  return best;
}

function distance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 3;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length]!;
}
