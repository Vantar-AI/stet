// `stet brief`: two or three lines for the start of an agent session (for example a Claude Code SessionStart hook).
import { buildReport } from "./report";
import { today } from "./spec";

export function brief(root: string, on: string = today()): string {
  const r = buildReport(root, on);
  const parts: string[] = [];
  if (r.expired.length) parts.push(`${r.expired.length} expired`);
  if (r.changed.length) parts.push(`${r.changed.length} changed after the check`);
  if (r.conflicts.length) parts.push(`${r.conflicts.length} conflicts`);
  if (r.needs_sign.length) parts.push(`${r.needs_sign.length} wait for a person to sign`);
  if (r.expiring.length) parts.push(`${r.expiring.length} expire within ${r.expiring_days} days`);
  const head = `Stet (${r.name}): ${r.valid.length} valid facts${parts.length ? `; ${parts.join(", ")}` : ", nothing to do"}.`;
  if (!parts.length) return head;
  const first = [...r.expired.map((x) => x.file), ...r.changed.map((x) => x.file), ...r.needs_sign.map((x) => x.file), ...r.expiring.map((x) => x.file)].slice(0, 3);
  return `${head}\nFirst: ${first.join(", ")}. Read facts through Stet; run \`stet renew\` for the work queue or \`stet report\` for the full list.`;
}
