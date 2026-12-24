// The only place that writes to the terminal (since 0.24), and the only one that builds a command for a person to paste.
// Text that Stet did not write is data: it never moves the cursor, never starts a line and never becomes markup or a
// part of a command. Machines get the exact value (JSON), people get a visible form of it.

import { closeSync, openSync, writeSync } from "node:fs";
import { write as fsWrite } from "node:fs";
import type { Readable } from "node:stream";

/** Characters that a person cannot see, or that change what stands beside them: controls, line breaks, and all that Unicode calls ignorable (bidi, zero-width, tags, variation selectors). */
const HIDDEN = /[\p{Cc}\p{DI}\u2028\u2029\u2800\ufff9-\ufffb\p{Cs}]/u;
const EVERY_HIDDEN = new RegExp(HIDDEN, "gu");
const PICTURE = /^\p{Extended_Pictographic}$/u;
const JOINING = /^[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}]$/u;

/** A joiner or an emoji sign that belongs to its place: between two emoji, after one (❤️, 1️⃣), or between two letters of a script that needs it. */
function joins(s: string, i: number, c: string): boolean {
  if (c !== "\u200d" && c !== "\u200c" && c !== "\ufe0f") return false;
  const after = String.fromCodePoint(s.codePointAt(i + 1) ?? 0);
  const before = [...s.slice(Math.max(0, i - 8), i)];
  if (c === "\ufe0f") return PICTURE.test(before.at(-1) ?? "") || (after === "\u20e3" && /^[0-9#*]$/.test(before.at(-1) ?? ""));
  if (JOINING.test(after) && JOINING.test(before.at(-1) ?? "")) return true;
  while (/^[\ufe0f\u{1f3fb}-\u{1f3ff}]$/u.test(before.at(-1) ?? "")) before.pop();
  return c === "\u200d" && PICTURE.test(after) && PICTURE.test(before.at(-1) ?? "");
}

function plain(v: unknown): string {
  try {
    return String(v ?? "");
  } catch {
    return JSON.stringify(v) ?? ""; // an object of a file with its own "toString"
  }
}

/** The text in one line with each hidden character visible, as \u{1b}. Two different texts stay different to the eye. */
export function clean(v: unknown): string {
  const s = plain(v);
  return HIDDEN.test(s) ? s.replace(EVERY_HIDDEN, (c, i: number) => (joins(s, i, c) ? c : `\\u{${c.codePointAt(0)!.toString(16)}}`)) : s;
}

/** clean, with runs of spaces as one space, cut after `max` characters. */
export function show(v: unknown, max = 2000): string {
  const s = plain(v);
  const t = clean(s.length > 4 * max ? s.slice(0, 4 * max) : s).replace(/\p{Zs}{2,}/gu, " ");
  const a = [...t];
  return a.length > max || s.length > 4 * max ? `${a.slice(0, max).join("")}… (${s.length} characters)` : t;
}

/** A value of others inside a sentence of advice: a plain name or address as it is, any other in quotes that it cannot close. */
export const quoted = (v: unknown): string => (/^[\p{L}\p{N}._/~:@%+=&?#,()-]{1,300}$/u.test(clean(v)) ? clean(v) : inQuotes(v));
export const inQuotes = (v: unknown): string => `"${show(v, 300).replaceAll('"', "'")}"`;

/** JSON with each hidden character as \uXXXX: a parser gets the same value. */
export const json = (data: unknown): string =>
  (JSON.stringify(data, null, 2) ?? "null").replace(EVERY_HIDDEN, (c) => (c === "\n" ? c : [...Array(c.length).keys()].map((i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`).join("")));

// ---------- text for a terminal ----------

/** What a message is made of. Who wrote a part is known where the message is built, and nobody looks for it in the text later. */
interface Part {
  /** own: words of Stet. value: a text of others. command: what a person copies, in one piece. mixed: lines that Stet built from both (raw). */
  kind: "own" | "value" | "command" | "mixed";
  /** As people see it: no control characters but the colours and line breaks of Stet itself. */
  text: string;
  /** As machines get it, when that is another text. */
  exact?: string;
}
/** Text that may go to a terminal: Stet's own words, and the values of others in their visible form. Made only here. */
class Shown {
  constructor(readonly parts: readonly Part[]) {}
  /** For a pipe or a log. */
  toString(): string {
    return this.parts.map((p) => p.text).join("");
  }
  /** For JSON: the same words with the exact values. */
  exact(): string {
    return this.parts.map((p) => p.exact ?? p.text).join("");
  }
  toJSON(): string {
    return this.exact();
  }
}
export type { Shown };

/** A value of others at the start of a line must not look like a mark of Stet (✓ ✗ ⚠ • ? !) in a log either: it stands in quotes. */
const MARK = /^[\s\p{M}]*(?:[\p{So}•·‣◦→⇒⟶√×∨❯›»>|–—]|[?!+*#~-](?=\s)|stet\s)/u;
/** Parts one after the other, and the end of their text. */
class Parts {
  readonly list: Part[] = [];
  private end = "";
  own(text: string): void {
    if (text) this.add({ kind: "own", text });
  }
  private add(p: Part): void {
    this.list.push(p);
    this.end = (this.end + p.text.slice(-40)).slice(-40);
  }
  put(v: unknown): void {
    if (v instanceof Shown) for (const p of v.parts) this.add(p);
    else if (typeof v === "number") this.own(String(v));
    else {
      const [exact, text] = [plain(v), show(v)];
      if (exact) this.add({ kind: "value", text: MARK.test(text) && /(?:^|\n)\s*$/.test(this.end) ? `"${text}"` : text, exact });
    }
  }
}

/** A line of Stet: the fixed text is ours, each ${value} is data of others, a ${say`…`} inside goes in as it is. */
export function say(own: TemplateStringsArray, ...values: unknown[]): Shown {
  const o = new Parts();
  own.forEach((t, i) => {
    o.own(t);
    if (i < values.length) o.put(values[i]);
  });
  return new Shown(o.list);
}
/** A list of values or of lines. `sep` is ours, and so is `none`, for an empty list. */
export function joined(items: Iterable<unknown>, sep = ", ", none = ""): Shown {
  const o = new Parts();
  let n = 0;
  for (const x of items) {
    if (x === undefined || x === "") continue;
    if (n++) o.own(sep);
    o.put(x);
  }
  if (!n) o.own(none);
  return new Shown(o.list);
}
/** A word from a list in our code (a level, a status), typed as a string. Look at each new use: nobody else may choose it. */
export const ours = (v: string): Shown => new Shown([{ kind: "own", text: clean(v) }]);
export const pad = (v: unknown, n: number): Shown => say`${v}${ours(" ".repeat(Math.max(0, n - String(v instanceof Shown ? v : show(v)).length)))}`;
/** A command, a path or JSON that a person copies: every character as it is but hidden ones, and no line of it is broken. */
export const paste = (v: string): Shown => joined(v.split("\n").map((l) => new Shown([{ kind: "command", text: clean(l), exact: l }])), "\n");
/** One command of Stet with its values, inside a message. Text that repeats it later is only text. */
export const command = (v: string): Shown => new Shown([{ kind: "command", text: clean(v), exact: v }]);
/** The text of a fact: its own lines, each one indented, so that none looks like a line of Stet. */
export const block = (v: string): Shown => joined(v.replace(/\r\n?/g, "\n").split("\n").map((l) => (l.trim() ? new Shown([{ kind: "own", text: "  " }, { kind: "value", text: clean(l.replaceAll("\t", "    ")).trimEnd() }]) : say``)), "\n");
/** Lines that Stet built from its own text and cleaned values (reports). One without spaces in front starts with our own text. Look at each new use. */
export const raw = (v: string): Shown => joined(v.split("\n").map((l) => new Shown([{ kind: "mixed", text: clean(l) }])), "\n");
export const colour = (code: 1 | 2 | 31 | 32 | 33, v: Shown): Shown => new Shown([{ kind: "own", text: `\x1b[${code}m` }, ...v.parts, { kind: "own", text: "\x1b[0m" }]);

// Most messages travel as strings: in an error, or as `why`. Their parts go beside them under a symbol, which JSON, a hash and a signature do not see.
const SAID = Symbol("said");
export interface Said {
  [SAID]?: Shown;
}
/** `{ [key]: text }` with the parts of the text beside it. A copy ({ ...x }) keeps them. */
export const said = <K extends string>(key: K, x: Shown | string): Record<K, string> & Said => (x instanceof Shown ? { [key]: x.exact(), [SAID]: x } : { [key]: x }) as unknown as Record<K, string> & Said;
/** An error whose message has a command in it. */
export const failure = (x: Shown): Error => Object.assign(new Error(x.exact()), { [SAID]: x });
/** `text` from `from`: with its parts, when it is still the text that they make. Else it is one value of others, with room for our longest one. */
export function message(text: unknown, from?: object): Shown {
  if (text instanceof Shown) return text;
  if (text instanceof Error) return message(text.message, text);
  const x = (from as Said | undefined)?.[SAID];
  return x instanceof Shown && x.exact() === text ? x : new Shown([{ kind: "value", text: show(text, 6000), exact: plain(text) }]);
}

const COLOUR = /\x1b\[\d+m/y;
const COLOURS = /\x1b\[\d+m/g;
/** A hash, a path or an address: it stays whole too. */
const WHOLE = /(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?!\w)|(?:https?:\/|~|\.{1,2})?\/[\p{L}\p{N}._/~@%+=:,-]+/uy;
/** Two columns for each letter that may need them. */
function wide(t: string): number {
  let n = 0;
  for (const c of t.replace(COLOURS, "")) n += c < "\u0300" || c === "…" ? 1 : 2;
  return n;
}
const FLAG = /[\u{1f1e6}-\u{1f1ff}]/gu;
/** A sign that belongs to the one before it: no break there (but a run of them without an end is broken, see layLine). */
const belongs = (cur: string, c: string): boolean =>
  c >= "\u0300" && (/^[\p{M}\u200d\u{1f3fb}-\u{1f3ff}]$/u.test(c) || cur.endsWith("\u200d") || (c.search(FLAG) === 0 && (/(?:[\u{1f1e6}-\u{1f1ff}])+$/u.exec(cur.slice(-400))?.[0].match(FLAG)?.length ?? 0) % 2 === 1));

/**
 * One line for a terminal. A line that holds a text of others never starts with it: in front stands `|`, which sh, bash
 * and zsh refuse as the start of a command, and so does each line that we break off. It does not matter where a break
 * falls, or what the text says. Only a command of Stet, or what stands alone for a person to copy, has a line without it.
 */
function layLine(parts: Part[], width: number, done: string[]): void {
  const others = parts.some((p) => p.kind === "value" || p.kind === "mixed");
  const indent = others ? "    | " : "      ";
  let cur = "";
  let n = 0; // the width of `cur`
  let space = -1; // where the last space of `cur` ends
  let blank = true; // `cur` has no word yet
  let last = parts.length - 1; // the last part with something to see
  while (last > 0 && !parts[last]!.text.replace(COLOURS, "").trim()) last--;
  const end = parts[last]?.text.replace(/(?:\s|\x1b\[\d+m)+$/, "").length ?? 0;
  const next = (at = cur.length) => {
    done.push(cur.slice(0, at).trimEnd());
    const left = cur.slice(at).trimStart();
    blank = !left.replace(COLOURS, "");
    cur = indent + left;
    n = wide(cur);
    space = -1;
  };
  let before = ""; // our text in front of the first text of others
  for (const p of parts) {
    if (p.kind === "own") before += p.text.replace(COLOURS, "");
    else {
      const own = (p.kind === "mixed" ? /^\s+(?=\S)/.exec(p.text)?.[0] : undefined) ?? (p.kind === "value" ? "" : undefined);
      if (own !== undefined && /^[\s"'([]*$/.test(before)) {
        cur = `${/^\s*/.exec(before + own)![0]}| `;
        n = wide(cur);
      }
      break;
    }
  }
  let gap = cur ? cur.length - 2 : 0; // spaces that stand in front of the mark now
  const start = done.length;
  parts.forEach((p, k) => {
    const t = p.text;
    const more = (i: number) => k < last || (k === last && i < end);
    if (p.kind === "command") {
      if (!t) return;
      const w = wide(t);
      const moved = !blank && n + w > width;
      if (moved) next();
      const alone = blank;
      if (alone && cur === indent) [cur, n] = ["      ", 6];
      cur += t;
      n += w;
      blank = false;
      // A line that starts with a command holds nothing else, and nothing stands behind what is wider than the terminal.
      if (((alone && (others || moved)) || n > width) && more(t.length)) next();
      return;
    }
    for (let i = 0; i < t.length; ) {
      COLOUR.lastIndex = WHOLE.lastIndex = i;
      const code = p.kind === "own" ? COLOUR.exec(t)?.[0] : undefined;
      if (code) {
        cur += code;
        i += code.length;
        continue;
      }
      const whole = /[\w/.~]/.test(cur.slice(-1)) ? undefined : WHOLE.exec(t)?.[0];
      if (whole) {
        const w = wide(whole);
        if (!blank && n + w > width) next(space > 0 ? space : undefined);
        cur += whole;
        n += w;
        blank = false;
        i += whole.length;
        if (n > width && more(i)) next();
        continue;
      }
      const c = String.fromCodePoint(t.codePointAt(i)!);
      i += c.length;
      if (c === " " && gap) {
        gap--;
        continue;
      }
      const w = wide(c);
      if (n + w > width && !blank && (n > 4 * width || !belongs(cur, c))) next(space > 0 && indent.length + wide(cur.slice(space)) + w <= width ? space : undefined);
      if (c === " " && blank && done.length > start) continue;
      cur += c;
      n += w;
      if (c !== " ") blank = false;
      else if (!blank) space = cur.length;
    }
  });
  done.push(cur.trimEnd());
}
/** Break the lines that are wider than the terminal ourselves. */
export function lay(x: Shown, columns: number): string {
  const width = Math.max(columns, 20) - 1;
  const done: string[] = [];
  let line: Part[] = [];
  for (const p of x.parts) {
    const pieces = p.kind === "own" ? p.text.split("\n") : [p.text];
    pieces.forEach((text, i) => {
      if (i) {
        layLine(line, width, done);
        line = [];
      }
      if (text) line.push({ kind: p.kind, text });
    });
  }
  layLine(line, width, done);
  return done.join("\n");
}

const write = (to: 1 | 2, x: Shown | (Shown | undefined)[]) => {
  const stream = to === 1 ? process.stdout : process.stderr;
  const text = Array.isArray(x) ? joined(x, "\n") : x;
  stream.write(`${stream.isTTY ? lay(text, stream.columns || 80) : text}\n`);
};
/** Lines for a person on stdout. */
export const print = (x: Shown | (Shown | undefined)[]): void => write(1, x);
/** A line on stderr. */
export const warn = (x: Shown): void => write(2, x);
/**
 * What a person is about to sign (since 0.25): on the terminal itself, where the question for the password stands too.
 * stderr can lead to a file, or to another program that would keep the text for itself. Without a terminal: stderr.
 */
export function tellPerson(x: Shown): void {
  let tty: number;
  try {
    tty = openSync("/dev/tty", "w");
  } catch {
    return warn(x);
  }
  try {
    const all = Buffer.from(`${lay(x, process.stderr.columns || process.stdout.columns || 80)}\n`);
    for (let at = 0; at < all.length; ) at += writeSync(tty, all, at);
  } finally {
    closeSync(tty);
  }
}
export const printJson = (data: unknown): void => void process.stdout.write(`${json(data)}\n`);
/** One value: exact in a pipe, visible on a terminal. */
export const printValue = (v: string): void => (process.stdout.isTTY ? write(1, say`${v}`) : void process.stdout.write(`${v}\n`));

const LOG_LINE = 6000; // letters of one line that are shown
const LOG_WAITS = 1 << 18; // letters that may wait for a slow reader of our stderr
/**
 * The stderr of another program on ours, line by line, each with `name|` in front. The other program is never held up and
 * the memory stays small: what comes faster than somebody reads it is left out, and counted. The promise ends with the stream.
 */
export function relay(from: Readable, name: string): Promise<void> {
  const tty = process.stderr.isTTY;
  let rest = "";
  let skip = false; // inside a line that is too long
  let wait = "";
  let out: Buffer | undefined; // what is being written
  let lost = 0;
  let over: () => void;
  const done = new Promise<void>((ok) => (over = ok));
  let ended = false;
  const line = (l: string) => {
    if (wait.length > LOG_WAITS) return void lost++;
    const x = say`${ours(name)}| ${raw((l.length > LOG_LINE ? `${l.slice(0, LOG_LINE)}…` : l).replace(/\x1b\[[\d;]*m/g, "").replaceAll("\t", "  ").trimEnd())}`;
    wait += `${tty ? lay(x, process.stderr.columns || 80) : x}\n`;
  };
  const pump = () => {
    if (out) return;
    if (lost) wait += `${name}| (${lost} lines left out: nobody read them in time)\n`;
    if (!wait) return void (ended && over());
    lost = 0;
    out = Buffer.from(wait);
    wait = "";
    next();
  };
  // Not process.stderr: Node waits in it until somebody reads, and then the gateway would stand still.
  const next = () =>
    fsWrite(2, out!, (e, n) => {
      if (e && e.code !== "EAGAIN") return void ((out = undefined), (wait = ""), (lost = 0), over()); // nobody reads it any more
      out = out!.subarray(e ? 0 : n);
      if (out.length) return void setTimeout(next, e ? 20 : 0);
      out = undefined;
      pump();
    });
  from.setEncoding("utf8");
  from.on("data", (d: string) => {
    const lines = (rest + d).split("\n");
    rest = lines.pop()!;
    for (const l of lines) skip ? (skip = false) : line(l);
    if (skip) rest = "";
    else if (rest.length > LOG_LINE) {
      line(rest);
      rest = "";
      skip = true;
    }
    pump();
  });
  from.once("close", () => {
    if (rest) line(rest);
    ended = true;
    pump();
  });
  from.on("error", () => {});
  return done;
}

// ---------- Markdown and HTML ----------

/** Text of others in Markdown: it cannot break a table, add markup, a link or a mention, or form an entity. */
export const md = (v: unknown): string =>
  clean(v)
    .replace(/[\\`*_<>[\]&#~:]/g, (c) => `\\${c}`) // ":" too: no auto-links
    .replaceAll("|", "&#124;") // not every parser of tables reads "\|" the same way
    .replaceAll("@", "&#64;<wbr>") // the page then has "@" and the name in two pieces of text: no mention, no mail address
    .replace(/www\./gi, (w) => `${w.slice(0, 3)}\\.`);
/** A name or a command as code in a Markdown table: a fence longer than any backtick run inside, or HTML for a name with "|". */
export function mdCode(v: unknown): string {
  const s = clean(v);
  if (s.includes("|")) return `<code>${md(s)}</code>`;
  const fence = "`".repeat([...s.matchAll(/`+/g)].reduce((n, m) => Math.max(n, m[0].length), 0) + 1);
  return /`|^ | $/.test(s) ? `${fence} ${s} ${fence}` : `${fence}${s}${fence}`;
}
export const esc = (v: unknown): string => clean(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

// ---------- values in a command that a person pastes (POSIX shells: sh, bash, zsh) ----------

/** Text that does no harm outside quotes too: letters, digits, spaces and a few signs, and no word that is a flag. */
const MILD = /^(?!.*(?:^|[ '])-)[\p{L}\p{M}\p{N} ._/@:+'-]*$/u;

/**
 * One word for the shell: plain text as it is, any other in single quotes. A `=` at the start is not plain (zsh reads
 * `=ls` as /bin/ls). Undefined, so no command, when a person could not see or copy it safely:
 * - control or invisible characters, or more than 1000 characters;
 * - `"` or `\`: the command also stands in JSON, and its raw text there has another value;
 * - `'` beside anything that is not MILD, in this value or in `beside`, the other values of the same command. In raw
 *   JSON the `'\''` of the shell becomes `'\\''`, which turns inside and outside of all later quotes around;
 * - on Windows, when it needs quotes at all: cmd.exe and PowerShell have other rules.
 */
export function shellArg(v: string, beside: string[] = []): string | undefined {
  if (v.length > 1000 || clean(v) !== v || /["\\\p{Cs}]/u.test(v)) return undefined;
  if (v.includes("'") && ![v, ...beside].every((x) => MILD.test(x))) return undefined;
  const windows = process.platform === "win32";
  if (/^[\w./@+:-][\w./@+:=,%-]*$/.test(v) && !(windows && v.includes("%"))) return v; // cmd.exe reads %PATH%
  return windows ? undefined : `'${v.replaceAll("'", "'\\''")}'`;
}

/** A flag with its value. A value that starts with `-` would be read as the next flag. */
export function shellFlag(name: string, v: string, beside: string[] = []): string | undefined {
  const a = shellArg(v, beside);
  return a === undefined ? undefined : v.startsWith("-") ? `--${name}=${a}` : `--${name} ${a}`;
}

/** A value whose reader knows it: `what` stands there when there is no word for it. */
export const shellWord = (v: string, what: string, beside: string[] = []): string => shellFile(v, beside) ?? `<${what}>`;
/** A file of the fact folder as an operand. */
export const shellFile = (path: string, beside: string[] = []): string | undefined => shellArg(path.startsWith("-") ? `./${path}` : path, beside);
export const RENAME_FIRST =
  process.platform === "win32"
    ? "There is no command for this name on Windows: cmd.exe and PowerShell read quotes in other ways. Rename the file, with only letters, digits and . _ - in its name."
    : "Rename the file first: its name has quotes, a backslash, control or invisible characters, or is too long, so there is no safe command for it.";
