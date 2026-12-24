// `stet brief`: two or three lines for the start of an agent session (for example a Claude Code SessionStart hook).
import { buildReport } from "./report";
import { clean } from "./show";
import { today } from "./spec";

/** This text goes into an agent's context: a name with a space could be a sentence, so it only counts there. */
const plain = (name: string) => name.length <= 60 && !/["\s]/u.test(name) && clean(name) === name;

export function brief(root: string, on: string = today()): string {
  const r = buildReport(root, on);
  const parts: string[] = [];
  if (r.expired.length) parts.push(`${r.expired.length} expired`);
  if (r.changed.length) parts.push(`${r.changed.length} changed after the check`);
  if (r.conflicts.length) parts.push(`${r.conflicts.length} conflicts`);
  if (r.needs_sign.length) parts.push(`${r.needs_sign.length} wait for a person to sign`);
  if (r.expiring.length) parts.push(`${r.expiring.length} expire within ${r.expiring_days} days`);
  const head = `Stet (${plain(r.name) ? r.name : "this folder"}): ${r.valid.length} valid facts${parts.length ? `; ${parts.join(", ")}` : ", nothing to do"}.`;
  if (!parts.length) return head;
  const names = [...r.expired.map((x) => x.file), ...r.changed.map((x) => x.file), ...r.needs_sign.map((x) => x.file), ...r.expiring.map((x) => x.file)];
  const first = names.filter(plain).slice(0, 3);
  const others = names.length - first.length;
  return `${head}\n${first.length ? `First: ${first.map((n) => `"${n}"`).join(", ")}${others ? `, and ${others} more` : ""}. ` : ""}Read facts through Stet; run \`stet renew\` for the work queue or \`stet report\` for the full list.`;
}
