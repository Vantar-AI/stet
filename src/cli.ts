#!/usr/bin/env bun
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { attest, sign, StetError, type AttestResult } from "./attest";
import { check, stats, type Finding } from "./check";
import { loadConfig, writeDefaultConfig } from "./config";
import { ensureKeys, readReceipts, verifyLines, verifyReceipts, writeReceipt, factRef } from "./receipts";
import { buildFactsDoc, fetchVerified, writeFactsDoc } from "./publish";
import { renewQueue } from "./renew";
import { buildReport, renderHtml, renderText } from "./report";
import { readFact, scan } from "./scan";
import { getFact, searchFacts, type Mode } from "./serve";
import { today } from "./spec";

const VERSION = "0.2.2";

const HELP = `stet ${VERSION} — certificates for the facts your AI agents use

Usage: stet <command> [options]   (JSON output when piped or with --json)

  init                         Create .stet/ (config + signing key) in --root
  check [--stats] [--strict] [--format github]   List expired, unsourced, unsigned and conflicting facts. Exit 1 on errors.
  report [--html <file>]       Folder health for people: what to sign, conflicts, expired, receipts (terminal, HTML or JSON)
  renew [--max N]              Work queue for an agent: which facts to re-check and the exact next command
  attest <file> --by agent:<id> --result confirmed|changed|refuted --evidence "..." [--source s] [--risk low|high] [--owner o] [--subject s --value v]
  sign <file> --by person:<email> [--note "..."]   A person confirms a high-risk fact
  get <file> [--mode verified|annotate]            Read one fact through the certificate gate (writes a receipt)
  search <query> [--mode ..] [--limit N]           Search facts; verified mode serves only valid facts
  receipts [verify] [--limit N]                    Show or verify the signed receipt chain
  receipts verify --file <x.jsonl> --key <public.pem>   Verify someone else's receipts (auditors)
  publish --origin <domain> [--out <dir>]          Write signed .well-known/stet.json with valid facts marked public: true
  fetch <domain|url> [--key <pem>] [--mode ..]     Read another company's public facts; checks signature, hashes, validity
  mcp                          Start the MCP server (stdio)

Common: --root <dir> (default: cwd) · --json · --agent <id> (for receipts) · --no-receipt
        --mandate <id|uri|file> (or STET_MANDATE): the permission the agent acts under, recorded in receipts
Exit codes: 0 ok · 1 check found errors · 2 usage or input error`;

type Flags = Record<string, string | boolean>;

function parseArgs(argv: string[]): { cmd?: string; pos: string[]; flags: Flags } {
  const pos: string[] = [];
  const flags: Flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      const [k, inline] = a.slice(2).split("=", 2) as [string, string | undefined];
      if (inline !== undefined) flags[k] = inline;
      else if (argv[i + 1] !== undefined && !argv[i + 1]!.startsWith("--")) flags[k] = argv[++i]!;
      else flags[k] = true;
    } else pos.push(a);
  }
  return { cmd: pos.shift(), pos, flags };
}

const str = (f: Flags, k: string) => (typeof f[k] === "string" ? (f[k] as string) : undefined);
const num = (f: Flags, k: string) => (str(f, k) ? Number(str(f, k)) : undefined);

function out(data: unknown, human: () => string, flags: Flags) {
  const asJson = flags.json === true || !process.stdout.isTTY;
  process.stdout.write(asJson ? JSON.stringify(data, null, 2) + "\n" : human() + "\n");
}

function fail(code: string, message: string, flags: Flags): never {
  const asJson = flags.json === true || !process.stdout.isTTY;
  if (asJson) process.stdout.write(JSON.stringify({ error: { code, message } }, null, 2) + "\n");
  else process.stderr.write(`stet: ${message}\n`);
  process.exit(2);
}

function fileArg(root: string, pos: string[], flags: Flags): string {
  const rel = pos[0];
  if (!rel) fail("BAD_ARGS", "missing <file>", flags);
  const abs = resolve(root, rel);
  if (!abs.startsWith(root + "/") || !existsSync(abs)) fail("NOT_FOUND", `no such file under root: ${rel}`, flags);
  return abs;
}

// GitHub Actions: one annotation per finding, plus a Markdown table in the job summary.
function githubReport(root: string, findings: Finding[], s: ReturnType<typeof stats>, errors: number): string {
  const esc = (v: string) => v.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  const escProp = (v: string) => esc(v).replace(/:/g, "%3A").replace(/,/g, "%2C");
  const cmd = { error: "error", warn: "warning", info: "notice" } as const;
  const lines = findings.map((f) => {
    const file = relative(process.cwd(), join(root, f.file)).split(sep).join("/");
    return `::${cmd[f.level]} file=${escProp(file)},title=${escProp(`stet ${f.code}`)}::${esc(`${f.message}\nFix: ${f.fix}`)}`;
  });
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) {
    const cell = (v: string) => v.replace(/\|/g, "\\|").replace(/\n/g, " ");
    const md = [
      `## Stet check: ${errors ? `✗ ${errors} errors` : "✓ no errors"}`,
      "",
      `${s.files} facts · ${s.certified} certified · ${s.valid} valid · ${s.uncertified} uncertified`,
      "",
      ...(findings.length ? ["| Level | Code | File | Message |", "|---|---|---|---|", ...findings.map((f) => `| ${f.level} | ${f.code} | \`${cell(f.file)}\` | ${cell(f.message)} |`)] : []),
      "",
    ].join("\n");
    appendFileSync(summary, md);
  }
  lines.push(`${s.files} facts · ${s.valid} valid · ${errors ? `${errors} errors` : "no errors"}`);
  return lines.join("\n");
}

async function main() {
  const { cmd, pos, flags } = parseArgs(process.argv.slice(2));
  if (!cmd || cmd === "help" || flags.help) return void process.stdout.write(HELP + "\n");
  if (cmd === "version" || flags.version) return void process.stdout.write(VERSION + "\n");
  const root = resolve(str(flags, "root") ?? process.cwd());
  if (!existsSync(root)) fail("NOT_FOUND", `root does not exist: ${root}`, flags);
  const agent = str(flags, "agent") ?? process.env.STET_AGENT ?? "unknown";
  const receipts = flags["no-receipt"] !== true;
  if (str(flags, "mandate")) process.env.STET_MANDATE = str(flags, "mandate");
  const mode = (str(flags, "mode") ?? "verified") as Mode;
  if (mode !== "verified" && mode !== "annotate") fail("BAD_ARGS", "--mode must be verified or annotate", flags);

  try {
    switch (cmd) {
      case "init": {
        const cfg = writeDefaultConfig(root);
        const keys = ensureKeys(root);
        return out({ ok: true, config: cfg, public_key: keys.pub }, () => `Initialized Stet in ${root}\n  config: ${cfg}\n  public key: ${keys.pub} (commit it; private.pem is gitignored)`, flags);
      }
      case "check": {
        const cfg = loadConfig(root);
        const files = scan(root);
        const findings = check(files, { strict: flags.strict === true, expiringDays: cfg.expiring_days });
        const s = stats(files, findings);
        const errors = findings.filter((f) => f.level === "error").length;
        const shown = flags.all === true || flags.strict === true ? findings : findings.filter((f) => f.level !== "info");
        if (str(flags, "format") === "github") {
          process.stdout.write(githubReport(root, shown, s, errors) + "\n");
          process.exitCode = errors ? 1 : 0;
          return;
        }
        out({ root, on: today(), ok: errors === 0, stats: s, findings: flags.stats === true ? undefined : shown }, () => {
          const lines = flags.stats === true ? [] : shown.map((f) => `${f.level.padEnd(5)} ${f.code.padEnd(26)} ${f.file}\n      ${f.message}`);
          const codes = Object.entries(s.by_code).map(([k, v]) => `${k}=${v}`).join("  ");
          lines.push(
            `\n${s.files} facts · ${s.certified} certified · ${s.valid} valid · ${s.uncertified} uncertified (median age ${s.uncertified_age_days.median ?? "-"} days, ${s.uncertified_age_days.over_90} older than 90 days)`,
            s.stale_marked_but_served ? `${s.stale_marked_but_served} facts say SUPERSEDED/OUTDATED/DEPRECATED in their text but nothing stops an agent from reading them` : "",
            codes ? `findings: ${codes}` : "findings: none",
            errors ? `✗ ${errors} errors` : "✓ no errors",
          );
          return lines.join("\n");
        }, flags);
        process.exitCode = errors ? 1 : 0;
        return;
      }
      case "report": {
        const r = buildReport(root);
        const html = str(flags, "html");
        if (html) {
          writeFileSync(resolve(html), renderHtml(r));
          out({ ok: r.ok, html: resolve(html) }, () => `Wrote ${resolve(html)}`, flags);
        } else out(r, () => renderText(r, !process.env.NO_COLOR), flags);
        process.exitCode = r.ok ? 0 : 1;
        return;
      }
      case "renew": {
        const cfg = loadConfig(root);
        const tasks = renewQueue(scan(root), { expiringDays: cfg.expiring_days, max: num(flags, "max") ?? 20, includeUncertified: flags["skip-uncertified"] !== true });
        return out({ on: today(), tasks }, () => tasks.map((t) => `[${t.risk}] ${t.why.padEnd(11)} ${t.file}\n  → ${t.next}`).join("\n") || "Nothing to renew.", flags);
      }
      case "attest": {
        const abs = fileArg(root, pos, flags);
        const by = str(flags, "by");
        const result = str(flags, "result") as AttestResult | undefined;
        if (!by) fail("BAD_ARGS", "--by agent:<id> is required", flags);
        if (!result || !["confirmed", "changed", "refuted"].includes(result)) fail("BAD_ARGS", "--result must be confirmed, changed or refuted", flags);
        const risk = str(flags, "risk") as "low" | "high" | undefined;
        if (risk && risk !== "low" && risk !== "high") fail("BAD_ARGS", "--risk must be low or high", flags);
        const cert = attest(root, abs, { by: by!, result: result!, evidence: str(flags, "evidence") ?? "", source: str(flags, "source"), risk, owner: str(flags, "owner"), subject: str(flags, "subject"), value: str(flags, "value") });
        const f = readFact(root, abs);
        if (receipts) writeReceipt(root, { kind: "attest", agent: by!, tool: "attest", facts: [factRef(f)] });
        return out({ ok: true, file: f.path, certificate: cert }, () => `${f.path}: ${cert.status}${cert.status === "pending_sign" ? ` (high risk: ${cert.owner ?? "a person"} must run stet sign)` : ""}, expires ${cert.expires ?? "-"}`, flags);
      }
      case "sign": {
        const abs = fileArg(root, pos, flags);
        const by = str(flags, "by");
        if (!by) fail("BAD_ARGS", "--by person:<email> is required", flags);
        const cert = sign(root, abs, by!, str(flags, "note"));
        const f = readFact(root, abs);
        if (receipts) writeReceipt(root, { kind: "sign", agent: by!, tool: "sign", facts: [factRef(f)] });
        return out({ ok: true, file: f.path, certificate: cert }, () => `${f.path}: signed by ${by}, expires ${cert.expires}`, flags);
      }
      case "get": {
        const rel = pos[0];
        if (!rel) fail("BAD_ARGS", "missing <file>", flags);
        const r = getFact(root, rel!, { mode, agent, receipts });
        return out(r, () => (r.facts[0] ? `${r.facts[0].valid ? "✓ valid" : `⚠ ${r.facts[0].reason}`}\n\n${r.facts[0].content}` : `withheld: ${r.withheld[0]?.reason} (use --mode annotate to read it anyway)`), flags);
      }
      case "search": {
        const q = pos.join(" ");
        if (!q) fail("BAD_ARGS", "missing <query>", flags);
        const r = searchFacts(root, q, { mode, agent, receipts, limit: num(flags, "limit") });
        return out(r, () => [...r.facts.map((f) => `${f.valid ? "✓" : "⚠"} ${f.file}${f.reason ? ` (${f.reason})` : ""}\n  ${(f.snippet ?? "").replace(/\s+/g, " ").slice(0, 160)}`), r.withheld.length ? `\n${r.withheld.length} matching facts withheld (not valid): ${r.withheld.map((w) => `${w.file} [${w.reason}]`).join(", ")}` : ""].join("\n"), flags);
      }
      case "receipts": {
        if (pos[0] === "verify") {
          const file = str(flags, "file");
          const keyFile = str(flags, "key");
          if (file && !keyFile) fail("BAD_ARGS", "--file needs --key <public.pem>", flags);
          if (file && (!existsSync(file) || !existsSync(keyFile!))) fail("NOT_FOUND", "receipt file or key not found", flags);
          const v = file ? verifyLines(readFileSync(file, "utf8").split("\n").filter(Boolean), readFileSync(keyFile!, "utf8")) : verifyReceipts(root);
          out(v, () => (v.ok ? `✓ ${v.count} receipts, signatures and chain intact` : `✗ ${v.problems.length} problems:\n${v.problems.map((p) => `  ${p.id} ${p.problem}`).join("\n")}`), flags);
          process.exitCode = v.ok ? 0 : 1;
          return;
        }
        const all = readReceipts(root).map((r) => r.receipt);
        const last = all.slice(-(num(flags, "limit") ?? 20));
        return out({ count: all.length, receipts: last }, () => last.map((r) => `${r.ts} ${r.kind.padEnd(6)} ${r.agent} ${r.tool}${r.query ? ` "${r.query}"` : ""} → ${r.facts.map((f) => `${f.file}${f.valid ? "" : `[${f.reason}]`}`).join(", ") || "(no facts served)"}`).join("\n") || "No receipts yet.", flags);
      }
      case "publish": {
        const origin = str(flags, "origin");
        if (!origin) fail("BAD_ARGS", "--origin <domain> is required (the domain that will serve the file)", flags);
        const { doc, skipped } = buildFactsDoc(root, origin!);
        const path = writeFactsDoc(resolve(str(flags, "out") ?? root), doc);
        return out({ ok: true, path, published: doc.facts.map((f) => f.path), skipped }, () => [`Wrote ${path}: ${doc.facts.length} public facts`, ...skipped.map((x) => `  skipped ${x.file} (${x.reason})`), `Serve it at https://${origin}/.well-known/stet.json`].join("\n"), flags);
      }
      case "fetch": {
        const target = pos[0];
        if (!target) fail("BAD_ARGS", "missing <domain|url>", flags);
        const keyFile = str(flags, "key");
        if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `no such key file: ${keyFile}`, flags);
        const r = await fetchVerified(root, target!, { mode, agent, receipts, key: keyFile ? readFileSync(keyFile, "utf8") : undefined });
        const { url, problems, facts: served, withheld } = r;
        const v = { ok: r.ok, problems };
        out(r, () => [
          v.ok ? `✓ ${url}: signature and hashes ok` : `✗ ${url}: ${v.problems.join("; ")}`,
          ...served.map((f) => `${f.valid ? "✓" : "⚠"} ${f.path}${f.reason ? ` (${f.reason})` : ""}${f.value ? `: ${f.value}` : ""}`),
          ...withheld.map((w) => `withheld ${w.file} (${w.reason})`),
        ].join("\n"), flags);
        process.exitCode = v.ok ? 0 : 1;
        return;
      }
      case "mcp": {
        const { startMcp } = await import("./mcp");
        return void (await startMcp(root));
      }
      default:
        fail("BAD_ARGS", `unknown command: ${cmd}. Run stet help.`, flags);
    }
  } catch (e) {
    if (e instanceof StetError) fail(e.code, e.message, flags);
    fail("ERROR", (e as Error).message, flags);
  }
}

main();
