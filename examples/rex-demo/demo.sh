#!/usr/bin/env bash
# 30-second demo: Stet reports its state to the terminal tab (OSC 7501, shown by Rex).
# Works in any terminal; outside Rex the states are just invisible.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
stet() { bun "$REPO/src/cli.ts" "$@"; }
say() { printf '\n\033[1m$ %s\033[0m\n' "$*"; }

DIR="$(mktemp -d "${TMPDIR:-/tmp}/stet-rex-demo.XXXXXX")"
WATCH_PID=""
cleanup() {
  [ -n "$WATCH_PID" ] && kill "$WATCH_PID" 2>/dev/null || true
  rm -rf "$DIR"
}
trap cleanup EXIT
cd "$DIR"

say "stet init"
stet init >/dev/null
mkdir -p pricing faq
echo "Pro plan: 49 EUR per month." > price-list.txt
printf -- '---\ntitle: Pro plan price\n---\nThe Pro plan costs 49 EUR per month.\n' > pricing/pro-plan.md
printf -- '---\ntitle: Office hours\n---\nSupport answers 9-17 CET.\n' > faq/hours.md

say "stet attest faq/hours.md --by agent:claude --result confirmed ..."
stet attest faq/hours.md --by agent:claude --result confirmed \
  --source price-list.txt --evidence "read the support page"
say "stet attest pricing/pro-plan.md ... --risk high --owner anna@acme.com"
stet attest pricing/pro-plan.md --by agent:claude --result confirmed \
  --source price-list.txt --quote "49 EUR" --evidence "matches the price list" \
  --risk high --owner anna@acme.com

say "stet check --watch --term-state   (the tab shows: blocked, anna@acme.com must sign)"
if [ -t 1 ]; then
  stet check --watch --interval 1 --term-state &
  WATCH_PID=$!
else
  stet check || true # --watch needs a terminal; show one check instead
fi
sleep "${DEMO_WAIT:-8}"

say "stet sign pricing/pro-plan.md --by person:anna@acme.com"
stet sign pricing/pro-plan.md --by person:anna@acme.com

if [ -n "$WATCH_PID" ]; then
  wait "$WATCH_PID"
  WATCH_PID=""
else
  stet check
fi
say "done: every fact is valid"
sleep "${DEMO_HOLD:-3}"
