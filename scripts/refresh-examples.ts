// Move the dates in examples/brain and examples/broken to today, so a newcomer sees what the README promises:
// brain passes, broken fails. The certificates' dates move by the same number of days, so an expired fact stays
// expired and a valid one stays valid. Usage: bun scripts/refresh-examples.ts [YYYY-MM-DD]
// CI does not need this: it pins STET_TODAY to WRITTEN_FOR.
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const WRITTEN_FOR = "2026-12-01"; // the day the example dates were written for (CI's STET_TODAY)
const to = process.argv[2] ?? new Date().toISOString().slice(0, 10);
if (!/^\d{4}-\d{2}-\d{2}$/.test(to)) throw new Error("date must be YYYY-MM-DD");
const day = (s: string) => Date.parse(`${s}T00:00:00Z`) / 86_400_000;
const shift = day(to) - day(WRITTEN_FOR);
const iso = (d: number) => new Date(d * 86_400_000).toISOString().slice(0, 10);

const files = (dir: string): string[] => readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? files(join(dir, n)) : n.endsWith(".md") ? [join(dir, n)] : []));
const root = join(import.meta.dir, "..", "examples");
let changed = 0;
for (const f of [...files(join(root, "brain")), ...files(join(root, "broken"))]) {
  const text = readFileSync(f, "utf8");
  // Only the certificate dates; the body (and so content_sha256) stays the same.
  const next = text.replace(/^(\s+(?:checked_on|expires): )(\d{4}-\d{2}-\d{2})$/gm, (_, k: string, d: string) => k + iso(day(d) + shift));
  if (next !== text) {
    writeFileSync(f, next);
    changed++;
  }
}
console.log(`moved the dates of ${changed} example facts by ${shift} days (written for ${WRITTEN_FOR}, now ${to}). Do not commit this change.`);
