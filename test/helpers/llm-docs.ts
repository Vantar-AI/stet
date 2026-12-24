// The files in llm/ are what another LLM reads to use Stet. These helpers run their command blocks and read the codes
// out of the source, so that a file that is no longer true fails a test (test/llm-docs.test.ts, test/llm-errors.test.ts).
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import ts from "typescript";

export const REPO = resolve(import.meta.dir, "../..");
export const LLM = join(REPO, "llm");
export const llmFiles = () => readdirSync(LLM).filter((f) => f.endsWith(".md")).sort();
export const readLlm = (f: string) => readFileSync(join(LLM, f), "utf8");

export interface Command {
  text: string; // the command as written, also with a here-document
  exit?: number; // from "# exit N"
  shows: string[]; // from "# shows ..."
}
export interface Block {
  file: string;
  line: number; // of the opening fence
  mark?: "PERSON ONLY" | "NOT RUN IN THE TEST"; // from its first line
  why: string;
  commands: Command[];
}

const MARK = /^# (PERSON ONLY|NOT RUN IN THE TEST): (.+)$/;

/** The commands of one block. A command ends at a line end outside of quotes, a trailing backslash and a here-document. */
function commands(lines: string[]): Command[] {
  const out: Command[] = [];
  let cur: string[] = [];
  let heredoc: string | undefined;
  for (const l of lines) {
    if (heredoc !== undefined) {
      cur.push(l);
      if (l !== heredoc) continue;
      heredoc = undefined;
    } else if (!cur.length && l.startsWith("#")) {
      const last = out.at(-1);
      const exit = /^# exit (\d+)$/.exec(l);
      const shows = /^# shows (.+)$/.exec(l);
      if (exit && last) last.exit = Number(exit[1]);
      if (shows && last) last.shows.push(shows[1]!);
      continue;
    } else if (!cur.length && !l.trim()) continue;
    else {
      cur.push(l);
      heredoc = /<<-?'?(\w+)'?/.exec(l)?.[1];
      if (heredoc !== undefined) continue;
      const text = cur.join("\n");
      const quotes = (q: string) => text.replaceAll(q === "'" ? /"[^"]*"/g : /'[^']*'/g, "").split(q).length % 2 === 0;
      if (l.endsWith("\\") || quotes("'") || quotes('"')) continue;
    }
    out.push({ text: cur.join("\n"), shows: [] });
    cur = [];
  }
  if (cur.length) throw new Error(`a command does not end: ${cur[0]}`);
  return out;
}

/** Every ```sh block of a file. */
export function blocks(file: string, text = readLlm(file)): Block[] {
  const out: Block[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const lang = /^```(\w*)/.exec(lines[i]!)?.[1];
    if (lang === undefined) continue;
    const end = lines.indexOf("```", i + 1);
    if (end < 0) throw new Error(`${file}:${i + 1}: the block does not end`);
    if (lang === "sh") {
      const body = lines.slice(i + 1, end);
      const m = MARK.exec(body[0] ?? "");
      out.push({ file, line: i + 1, ...(m ? { mark: m[1] as Block["mark"] } : {}), why: m?.[2] ?? "", commands: commands(m ? body.slice(1) : body) });
    }
    i = end;
  }
  return out;
}

/** A folder with a `stet` that runs this source. */
export function stetInPath(dir: string): string {
  const bin = join(dir, "bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "stet"), `#!/bin/sh\nexec "${process.execPath}" "${join(REPO, "src/cli.ts")}" "$@"\n`, { mode: 0o755 });
  return bin;
}

export interface Ran {
  command: Command;
  block: Block;
  code: number;
  out: string;
}

/**
 * Run the blocks one after the other in one shell and one new folder, as a reader would who copies them. The person's
 * blocks run too, with keys that this folder makes: the test plays the person. An LLM must not.
 */
export async function runBlocks(dir: string, bs: Block[], env: Record<string, string> = {}): Promise<Ran[]> {
  const [work, home, log] = ["work", "home", "log"].map((d) => join(dir, d)) as [string, string, string];
  for (const d of [work, home, log]) mkdirSync(d, { recursive: true });
  const all = bs.filter((b) => b.mark !== "NOT RUN IN THE TEST").flatMap((block) => block.commands.map((command) => ({ block, command })));
  const script = all.map(({ command }, i) => `{ ${command.text}\n} > "$LOG/${i}.out" 2>&1; echo $? > "$LOG/${i}.code"\n`).join("");
  writeFileSync(join(dir, "run.sh"), script);
  const p = Bun.spawn(["sh", join(dir, "run.sh")], {
    cwd: work,
    stdout: "pipe",
    stderr: "pipe",
    stdin: "ignore",
    env: { PATH: `${stetInPath(dir)}:${process.env.PATH}`, HOME: home, TMPDIR: process.env.TMPDIR ?? "/tmp", LOG: log, STET_STATE_DIR: join(dir, "state"), STET_REGISTRY: join(dir, "no-registry"), ...env },
  });
  const [, err] = await Promise.all([p.exited, new Response(p.stderr).text()]);
  return all.map(({ block, command }, i) => {
    const f = (x: string) => join(log, `${i}.${x}`);
    if (!existsSync(f("code"))) throw new Error(`${block.file}:${block.line}: did not run: ${command.text}\n${err}`);
    return { block, command, code: Number(readFileSync(f("code"), "utf8")), out: readFileSync(f("out"), "utf8") };
  });
}

/** What is not as the file says, one line for each. */
export const wrong = (rs: Ran[]): string[] =>
  rs.flatMap(({ block, command, code, out }) => {
    const at = `${block.file}, block at line ${block.line}: ${command.text.split("\n")[0]}`;
    const text = out.length > 1500 ? `${out.slice(0, 1500)}…` : out;
    return [
      ...(code !== (command.exit ?? 0) ? [`${at}\n  exit ${code}, the file says ${command.exit ?? 0}\n${text}`] : []),
      ...command.shows.filter((s) => !out.includes(s)).map((s) => `${at}\n  does not show ${s}\n${text}`),
    ];
  });

// ---- the codes in the source

/** Drafts with no caller: nobody can get these codes. */
export const NOT_USED = ["delegation.ts", "delegation-internal.ts", "tee-nvidia.ts"];
/** String unions whose members are codes that a reader sees: file and name of the type (or of the member). */
const UNIONS: [string, string][] = [
  ["check.ts", "Code"], ["spec.ts", "reason"], ["validity.ts", "reason"], ["renew.ts", "why"], ["sources.ts", "SourceStatus"], ["net.ts", "NotReadKind"],
  ["gateway.ts", "GatewayReason"], ["onbehalfcheck.ts", "OnBehalfCode"], ["agentcert.ts", "Reason"], ["registry.ts", "AgentStatus"],
  ["receipts.ts", "problem"], ["compare.ts", "CompareResult"], ["witness.ts", "WitnessProblem"], ["evidence.ts", "EvidenceStatus"], ["evidence.ts", "EvidenceReason"],
  ["deal.ts", "DealStatus"], ["deal.ts", "DealReason"], ["deal.ts", "NotChecked"],
  ["tee.ts", "AttestProblem"], ["inference.ts", "InferenceProblem"], ["scitt.ts", "ScittProblem"], ["auditrecord.ts", "RecordProblem"], ["page.ts", "PageRefusal"],
];
const CODE = /^(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|stopped)$/;
const LEAD = /^([a-z]+(?:_[a-z]+)+):(?: |$)/;
const KEYS = new Set(["problem", "reason", "reasons", "code", "warning", "why", "result", "status"]);
const CALLS = /^(?:fail|bad|add|block)$|\.push$/;
/** Names of fields and of other formats that stand where a code can stand. */
const NOT_CODES = new Set(["ai_operation", "security_control", "on_behalf_of", "on_behalf_actions"]);

/** Every code that the program can answer with, and the files it comes from. */
export function codesInSource(src = join(REPO, "src")): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const found = new Set<string>();
  for (const f of readdirSync(src).filter((x) => x.endsWith(".ts") && !NOT_USED.includes(x))) {
    const add = (c: string) => void (NOT_CODES.has(c) || (out.get(c) ?? out.set(c, new Set()).get(c)!).add(f));
    const literals = (n: ts.Node): void => {
      if (ts.isStringLiteralLike(n)) {
        if (CODE.test(n.text)) add(n.text);
        const lead = LEAD.exec(n.text)?.[1];
        if (lead) add(lead);
      } else if (ts.isTemplateExpression(n)) {
        const lead = LEAD.exec(n.head.text)?.[1];
        if (lead) add(lead);
        const after = n.templateSpans.length ? /^: ([a-z]+(?:_[a-z]+)+): /.exec(n.templateSpans[0]!.literal.text)?.[1] : undefined; // `<serial>: code: …`
        if (after) add(after);
      } else if (ts.isConditionalExpression(n)) [n.whenTrue, n.whenFalse].forEach(literals);
      else if (ts.isBinaryExpression(n)) [n.left, n.right].forEach(literals);
      else if (ts.isParenthesizedExpression(n) || ts.isAsExpression(n)) literals(n.expression);
      else if (ts.isArrayLiteralExpression(n)) n.elements.forEach(literals);
    };
    const visit = (n: ts.Node): void => {
      if (ts.isUnionTypeNode(n)) {
        const p = n.parent as ts.Node & { name?: ts.Node };
        const u = UNIONS.find(([file, name]) => file === f && p.name?.getText() === name);
        if (u) {
          found.add(u.join(" "));
          for (const t of n.types) if (ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal)) add(t.literal.text);
        }
      }
      if (ts.isPropertyAssignment(n) && KEYS.has(n.name.getText())) literals(n.initializer);
      if (ts.isVariableDeclaration(n) && n.name.getText() === "reasons" && n.initializer) literals(n.initializer);
      if (ts.isCallExpression(n) && n.expression.getText() === "fail" && n.arguments[0] && ts.isStringLiteral(n.arguments[0]) && /^[A-Z]+$/.test(n.arguments[0].text)) add(n.arguments[0].text);
      if (ts.isCallExpression(n) && CALLS.test(n.expression.getText())) n.arguments.forEach(literals);
      if (f === "act.ts" && ts.isCallExpression(n) && n.expression.getText() === "add" && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) add(n.arguments[0].text); // also a code of one word
      if (ts.isNewExpression(n) && /Error$/.test(n.expression.getText())) n.arguments?.forEach(literals);
      ts.forEachChild(n, visit);
    };
    visit(ts.createSourceFile(f, readFileSync(join(src, f), "utf8"), ts.ScriptTarget.Latest, true));
  }
  const lost = UNIONS.map((u) => u.join(" ")).filter((u) => !found.has(u));
  if (lost.length) throw new Error(`these types are gone or have another name, correct UNIONS: ${lost.join(", ")}`);
  return out;
}

/** The codes in the first column of each table of errors.md whose head says "Code". */
export function codesInErrors(text = readLlm("errors.md")): string[] {
  const out: string[] = [];
  let inCodes = false;
  for (const l of text.split("\n")) {
    if (!l.startsWith("|")) inCodes = false;
    else if (/^\| Code \|/.test(l)) inCodes = true;
    else if (inCodes) out.push(...[...l.split("|")[1]!.matchAll(/`([^`]+)`/g)].map((m) => m[1]!));
  }
  return out;
}
