// Limits for text that a client, an agent or a file chooses, before it reaches a signed receipt (since 0.24).
// A decision always uses the full value or denies: only the copy in the log is cut (RECEIPTS.md, Bounded fields).
import { sha } from "./keys";

/** A decimal amount: at most 18 digits before the point (as the audit report always had it) and 8 after it. */
export const AMOUNT_RE = /^\d{1,18}(?:\.\d{1,8})?$/;
/** An ISO 4217 code. test/hook-rules.json holds the cases of both rules, also for the Python hooks in examples/. */
export const CURRENCY_RE = /^[A-Z]{3}$/;
/** Tool and action names. MCP asks servers for at most 128 characters, with a server prefix they get longer. */
export const MAX_NAME = 256;
/** A file path or a search query in a read receipt. */
export const MAX_TEXT = 1024;
/** One receipt line. */
export const MAX_LINE = 1024 * 1024;

/**
 * `s`, or when it is longer than `max`: its first 128 characters and the sha256 of all of it. Two different texts
 * never get the same form.
 */
export function bounded(s: string, max = MAX_NAME): string {
  return s.length <= max ? s : `${s.slice(0, 128).replace(/[\ud800-\udbff]$/, "")}…sha256:${sha(s)}`;
}

/** Does the text look like the short form of a longer one? */
export const isBounded = (s: string): boolean => /…sha256:[0-9a-f]{64}$/.test(s);
