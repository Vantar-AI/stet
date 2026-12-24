// `stet report`: one view of a fact folder for people. Terminal text, a self-contained HTML page, or JSON.
import { basename } from "node:path";
import { pinWarning } from "./anchor";
import { loadPeople } from "./people";
import { check, conflictGroups, stats, type Finding, type Stats } from "./check";
import { loadConfig } from "./config";
import { readReceipts, verifyReceipts } from "./receipts";
import { scan, type FactFile } from "./scan";
import { RENAME_FIRST, colour, command, esc, joined, md, mdCode, ours, paste, say, shellFile, type Shown } from "./show";
import { daysBetween, today } from "./spec";
import { factValidity } from "./validity";

export interface Report {
  root: string;
  name: string;
  on: string;
  stats: Stats;
  ok: boolean;
  needs_sign: { file: string; owner?: string; checked_by?: string; note?: string; command: string }[];
  conflicts: { subject: string; facts: { file: string; value: string }[] }[];
  expired: { file: string; expired_on: string; days: number; source?: string }[];
  expiring: { file: string; expires: string; days: number }[];
  expiring_days: number;
  changed: { file: string; source?: string }[];
  unconfirmed: { file: string; note?: string }[];
  other_errors: Finding[];
  stale_markers: string[];
  valid: { file: string; risk: string; expires?: string; checked_by?: string; value?: string }[];
  receipts: {
    count: number;
    chain_ok: boolean;
    problems: number;
    last_7_days: number;
    by_agent: { agent: string; count: number }[];
    invalid_served: number;
    top_facts: { file: string; reads: number }[];
    last?: string;
  };
}

export function buildReport(root: string, on: string = today()): Report {
  const cfg = loadConfig(root);
  const files = scan(root);
  const findings = check(files, { on, expiringDays: cfg.expiring_days, people: loadPeople(root) !== null, unpinned: pinWarning(root) });
  const s = stats(files, findings);
  const byPath = new Map<string, FactFile>(files.map((f) => [f.path, f]));
  const of = (code: Finding["code"]) => findings.filter((f) => f.code === code);

  const needs_sign = of("NEEDS_SIGN").map((f) => {
    const c = byPath.get(f.file)?.cert;
    const arg = shellFile(f.file);
    return { file: f.file, owner: c?.owner, checked_by: c?.checked_by, note: c?.note, command: arg === undefined ? RENAME_FIRST : command(`stet sign ${arg} --by person:<email> --key <their private.pem>`).exact() };
  });
  const conflicts = conflictGroups(files, on).map((g) => ({ subject: g[0]!.cert!.subject!, facts: g.map((f) => ({ file: f.path, value: f.cert!.value! })) }));
  const expired = of("EXPIRED").map((f) => {
    const c = byPath.get(f.file)!.cert!;
    return { file: f.file, expired_on: c.expires!, days: daysBetween(c.expires!, on), source: c.source };
  });
  const expiring = of("EXPIRING").map((f) => {
    const c = byPath.get(f.file)!.cert!;
    return { file: f.file, expires: c.expires!, days: daysBetween(on, c.expires!) };
  });
  const unconfirmed = of("UNCONFIRMED").map((f) => ({ file: f.file, note: byPath.get(f.file)?.cert?.note }));
  const shown = new Set(["NEEDS_SIGN", "CONFLICT", "EXPIRED", "EXPIRING", "UNCONFIRMED", "STALE_MARKER", "NO_CERT", "CHANGED"]);
  const other_errors = findings.filter((f) => !shown.has(f.code)); // errors and the warnings without their own section (UNKEYED_SIGN, NO_FACTS, NONE_VALID)
  const valid = files
    .filter((f) => factValidity(f, on).valid && !conflicts.some((c) => c.facts.some((x) => x.file === f.path)))
    .map((f) => ({ file: f.path, risk: f.cert!.risk, expires: f.cert!.expires, checked_by: f.cert!.checked_by, value: f.cert!.value }));

  const all = readReceipts(root).map((r) => r.receipt);
  const v = verifyReceipts(root);
  const since = Date.parse(`${on}T00:00:00Z`) - 7 * 86_400_000;
  const byAgent = new Map<string, number>();
  const reads = new Map<string, number>();
  let withheld = 0;
  for (const r of all) {
    byAgent.set(r.agent, (byAgent.get(r.agent) ?? 0) + 1);
    for (const f of r.facts) {
      if (r.kind === "read") reads.set(f.file, (reads.get(f.file) ?? 0) + 1);
      if (r.kind === "read" && !f.valid) withheld++;
    }
  }
  const top = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);

  return {
    root,
    name: basename(root),
    on,
    stats: s,
    ok: !findings.some((f) => f.level === "error"),
    needs_sign,
    conflicts,
    expired,
    expiring,
    expiring_days: cfg.expiring_days,
    changed: of("CHANGED").map((f) => ({ file: f.file, source: byPath.get(f.file)?.cert?.source })),
    unconfirmed,
    other_errors,
    stale_markers: of("STALE_MARKER").map((f) => f.file),
    valid,
    receipts: {
      count: all.length,
      chain_ok: v.ok,
      problems: v.problems.length,
      last_7_days: all.filter((r) => Date.parse(r.ts) >= since).length,
      by_agent: top(byAgent, 8).map(([agent, count]) => ({ agent, count })),
      invalid_served: withheld,
      top_facts: top(reads, 5).map(([file, reads]) => ({ file, reads })),
      last: all.at(-1)?.ts,
    },
  };
}

// ---------- terminal ----------

export function renderText(r: Report, color = false): Shown {
  const c = (code: Parameters<typeof colour>[0]) => (s: Shown) => (color ? colour(code, s) : s);
  const [red, yellow, green, bold, dim] = [c(31), c(33), c(32), c(1), c(2)];
  const dot = say`●`;
  const out: Shown[] = [];
  const section = (title: string, n: number, lines: Shown[], max = 15) => {
    if (!n) return;
    out.push(say``, bold(say`${ours(title)} (${n})`), ...lines.slice(0, max));
    if (lines.length > max) out.push(dim(say`  … ${lines.length - max} more (stet report --json)`));
  };
  const s = r.stats;
  out.push(bold(say`Stet report · ${r.name} · ${r.on}`));
  out.push(say`${s.files} facts · ${green(say`${r.valid.length} valid`)} · ${s.certified} certified · ${s.uncertified} never checked`);
  out.push(r.ok ? green(say`✓ no errors`) : red(say`✗ ${r.needs_sign.length + r.expired.length + r.changed.length + r.conflicts.length * 2 + r.other_errors.filter((f) => f.level === "error").length} problems need action`));

  section("Waiting for a person to sign", r.needs_sign.length, r.needs_sign.map((x) => say`  ${red(dot)} ${x.file}${x.owner ? dim(say` · owner ${x.owner}`) : ""}${x.note ? say`\n    ${dim(say`${x.note}`)}` : ""}\n    → ${paste(x.command)}`), 10);
  section("Conflicts (withheld from agents)", r.conflicts.length, r.conflicts.map((x) => say`  ${red(dot)} ${x.subject}: ${joined(x.facts.map((f) => say`${f.file}="${f.value}"`), " vs ")}`));
  section("Text changed after the check", r.changed.length, r.changed.map((x) => say`  ${red(dot)} ${x.file} ${dim(say`· re-check against ${x.source ?? "its source"}`)}`));
  section("Expired", r.expired.length, r.expired.map((x) => say`  ${red(dot)} ${x.file} ${dim(say`· expired ${x.days} days ago · source ${x.source ?? "-"}`)}`));
  section("Expiring soon", r.expiring.length, r.expiring.map((x) => say`  ${yellow(dot)} ${x.file} ${dim(say`· in ${x.days} days (${x.expires})`)}`));
  section("Marked unconfirmed (never served)", r.unconfirmed.length, r.unconfirmed.map((x) => say`  ${yellow(dot)} ${x.file}${x.note ? say`\n    ${dim(say`${x.note}`)}` : ""}`));
  section("Text says outdated but certificate is valid", r.stale_markers.length, r.stale_markers.map((f) => say`  ${yellow(dot)} ${f}`));
  section(r.other_errors.some((f) => f.level === "error") ? "Other errors" : "Warnings", r.other_errors.length, r.other_errors.map((f) => say`  ${f.level === "error" ? red(dot) : dim(dot)} ${f.code} ${f.file} ${dim(say`${f.message}`)}`));
  section("Valid facts", r.valid.length, r.valid.map((x) => say`  ${green(dot)} ${x.file}${x.value ? say`: ${x.value}` : ""} ${dim(say`· ${x.risk} risk · until ${x.expires} · ${x.checked_by}`)}`), 10);

  const rc = r.receipts;
  out.push(say``, bold(say`Receipts`));
  if (!rc.count) out.push(dim(say`  none yet: agents have not read through Stet`));
  else {
    out.push(say`  ${rc.count} receipts · ${rc.last_7_days} in the last 7 days · chain ${rc.chain_ok ? green(say`intact`) : red(say`BROKEN (${rc.problems} problems)`)}`);
    out.push(say`  ${rc.invalid_served} invalid facts were served with a warning (annotate mode)`);
    if (rc.by_agent.length) out.push(say`  by agent: ${joined(rc.by_agent.map((a) => say`${a.agent} ${a.count}`), " · ")}`);
    if (rc.top_facts.length) out.push(say`  most read: ${joined(rc.top_facts.map((f) => say`${f.file} (${f.reads})`), " · ")}`);
  }
  return joined(out, "\n");
}

// ---------- HTML ----------

export function renderHtml(r: Report): string {
  const s = r.stats;
  const table = (head: string[], rows: string[][]) =>
    rows.length ? `<table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table>` : `<p class="none">None.</p>`;
  // <bdi>: a right-to-left name does not change the order of the text beside it.
  const text = (v: unknown) => `<bdi>${esc(v)}</bdi>`;
  const code = (v: unknown) => `<code>${text(v)}</code>`;
  const block = (id: string, title: string, n: number, tone: string, body: string) =>
    `<section id="${id}"><h2><span class="dot ${tone}"></span>${esc(title)} <span class="n">${n}</span></h2>${body}</section>`;
  const tiles = [
    ["Facts", s.files, ""],
    ["Valid", r.valid.length, "ok"],
    ["Need a signature", r.needs_sign.length, r.needs_sign.length ? "bad" : ""],
    ["Conflicts", r.conflicts.length, r.conflicts.length ? "bad" : ""],
    ["Expired", r.expired.length, r.expired.length ? "bad" : ""],
    ["Never checked", s.uncertified, s.uncertified ? "warn" : ""],
  ]
    .map(([label, n, tone]) => `<div class="tile ${tone}"><div class="num">${n}</div><div class="lab">${esc(label)}</div></div>`)
    .join("");
  const rc = r.receipts;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Stet report · ${esc(r.name)} · ${esc(r.on)}</title>
<style>
:root{--fg:#1b1b1b;--mut:#6b6b6b;--line:#e6e3dc;--bg:#fbfaf7;--ok:#2f7d4f;--warn:#b7791f;--bad:#b3261e}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:40px 20px 80px}h1{font-size:26px;margin:0 0 4px}.sub{color:var(--mut);margin:0 0 24px}
.status{display:inline-block;padding:4px 10px;border-radius:999px;font-weight:600;font-size:13px;margin-bottom:24px}.status.ok{background:#e6f3ea;color:var(--ok)}.status.bad{background:#fbe9e7;color:var(--bad)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:32px}.tile{background:#fff;border:1px solid var(--line);border-radius:10px;padding:14px}
.tile .num{font-size:28px;font-weight:700}.tile .lab{color:var(--mut);font-size:13px}.tile.ok .num{color:var(--ok)}.tile.warn .num{color:var(--warn)}.tile.bad .num{color:var(--bad)}
section{margin:28px 0}h2{font-size:17px;margin:0 0 10px;display:flex;align-items:center;gap:8px}.n{color:var(--mut);font-weight:400}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block}.dot.ok{background:var(--ok)}.dot.warn{background:var(--warn)}.dot.bad{background:var(--bad)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:14px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);background:#f6f4ef}
tr:last-child td{border-bottom:0}code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:#f3f1ec;padding:1px 5px;border-radius:4px;word-break:break-all}
.none{color:var(--mut)}.note{color:var(--mut);font-size:13px}footer{margin-top:48px;color:var(--mut);font-size:13px}
@media (prefers-color-scheme:dark){:root{--fg:#ecebe8;--mut:#a3a19b;--line:#33322f;--bg:#161614}.tile,table{background:#1e1e1c}th{background:#232321}code{background:#2a2a27}.status.ok{background:#173322}.status.bad{background:#3a1714}}
</style></head><body><main>
<h1>Stet report · ${esc(r.name)}</h1>
<p class="sub">${esc(r.on)} · ${esc(r.root)}</p>
<div class="status ${r.ok ? "ok" : "bad"}">${r.ok ? "No errors" : "Action needed"}</div>
<div class="tiles">${tiles}</div>
${block("sign", "Waiting for a person to sign", r.needs_sign.length, "bad", table(["Fact", "Owner", "What the agent checked", "Command"], r.needs_sign.map((x) => [code(x.file), text(x.owner ?? "-"), `<span class="note">${text(x.note ?? "")}</span>`, code(x.command)])))}
${block("conflicts", "Conflicts (withheld from agents)", r.conflicts.length, "bad", table(["Subject", "Facts and values"], r.conflicts.map((x) => [text(x.subject), x.facts.map((f) => `${code(f.file)} = ${text(f.value)}`).join("<br>")])))}
${r.changed.length ? block("changed", "Text changed after the check", r.changed.length, "bad", table(["Fact", "Source"], r.changed.map((x) => [code(x.file), text(x.source ?? "-")]))) : ""}
${block("expired", "Expired", r.expired.length, "bad", table(["Fact", "Expired", "Source"], r.expired.map((x) => [code(x.file), `${text(x.expired_on)} (${x.days} days ago)`, text(x.source ?? "-")])))}
${block("expiring", "Expiring soon", r.expiring.length, "warn", table(["Fact", "Expires"], r.expiring.map((x) => [code(x.file), `${text(x.expires)} (in ${x.days} days)`])))}
${block("unconfirmed", "Marked unconfirmed (never served)", r.unconfirmed.length, "warn", table(["Fact", "Why"], r.unconfirmed.map((x) => [code(x.file), `<span class="note">${text(x.note ?? "")}</span>`])))}
${r.stale_markers.length ? block("stale", "Text says outdated but certificate is valid", r.stale_markers.length, "warn", table(["Fact"], r.stale_markers.map((f) => [code(f)]))) : ""}
${r.other_errors.length ? block("other", r.other_errors.some((f) => f.level === "error") ? "Other errors" : "Warnings", r.other_errors.length, r.other_errors.some((f) => f.level === "error") ? "bad" : "warn", table(["Code", "Fact", "Message"], r.other_errors.map((f) => [text(f.code), code(f.file), text(f.message)]))) : ""}
${block("valid", "Valid facts", r.valid.length, "ok", table(["Fact", "Value", "Risk", "Valid until", "Checked by"], r.valid.map((x) => [code(x.file), text(x.value ?? ""), text(x.risk), text(x.expires ?? ""), text(x.checked_by ?? "")])))}
<section id="receipts"><h2><span class="dot ${rc.chain_ok ? "ok" : "bad"}"></span>Receipts <span class="n">${rc.count}</span></h2>
${rc.count ? table(["", ""], [
    ["Signature chain", rc.chain_ok ? "intact" : `<b style="color:var(--bad)">broken (${rc.problems} problems)</b>`],
    ["Last 7 days", String(rc.last_7_days)],
    ["Invalid facts served with a warning (annotate mode)", String(rc.invalid_served)],
    ["By agent", rc.by_agent.map((a) => `${text(a.agent)} ${a.count}`).join(" · ")],
    ["Most read", rc.top_facts.map((f) => `${code(f.file)} (${f.reads})`).join("<br>")],
    ["Last receipt", text(rc.last ?? "")],
  ]) : `<p class="none">No receipts yet: agents have not read through Stet.</p>`}
</section>
<p class="note">${s.uncertified} facts were never checked. Run <code>stet renew</code> to give an agent the queue.</p>
<footer>Generated by Stet · checked facts, signed receipts · github.com/Vantar-AI/stet</footer>
</main></body></html>
`;
}

// ---------- Markdown (GitHub issues, job summaries, chat) ----------

export function renderMarkdown(r: Report): string {
  const t = (head: string[], rows: string[][]) => (rows.length ? [`| ${head.join(" | ")} |`, `|${head.map(() => "---").join("|")}|`, ...rows.map((row) => `| ${row.join(" | ")} |`)].join("\n") : "");
  const sec = (title: string, n: number, body: string) => (n ? `\n### ${title} (${n})\n\n${body}\n` : "");
  const s = r.stats;
  return [
    `## Stet report · ${md(r.name)} · ${r.on}`,
    "",
    `${r.ok ? "✓ No errors." : "✗ Action needed."} ${s.files} facts · ${r.valid.length} valid · ${s.uncertified} never checked`,
    sec("Waiting for a person to sign", r.needs_sign.length, t(["Fact", "Owner", "Command"], r.needs_sign.map((x) => [mdCode(x.file), md(x.owner ?? "-"), mdCode(x.command)]))),
    sec("Conflicts (withheld from agents)", r.conflicts.length, t(["Subject", "Values"], r.conflicts.map((x) => [md(x.subject), x.facts.map((f) => `${mdCode(f.file)} = ${md(f.value)}`).join("<br>")]))),
    sec("Text changed after the check", r.changed.length, t(["Fact", "Source"], r.changed.map((x) => [mdCode(x.file), md(x.source ?? "-")]))),
    sec("Expired", r.expired.length, t(["Fact", "Expired", "Source"], r.expired.map((x) => [mdCode(x.file), `${md(x.expired_on)} (${x.days} days ago)`, md(x.source ?? "-")]))),
    sec("Expiring soon", r.expiring.length, t(["Fact", "Expires"], r.expiring.map((x) => [mdCode(x.file), `${md(x.expires)} (in ${x.days} days)`]))),
    sec("Marked unconfirmed", r.unconfirmed.length, t(["Fact", "Why"], r.unconfirmed.map((x) => [mdCode(x.file), md(x.note ?? "")]))),
    `\nReceipts: ${r.receipts.count} · chain ${r.receipts.chain_ok ? "intact" : "BROKEN"} · ${r.receipts.last_7_days} in the last 7 days`,
    "",
  ].join("\n");
}
