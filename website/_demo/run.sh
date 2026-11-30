#!/usr/bin/env bash
# Recreates the demo brain used for every terminal block on the site and prints real output.
# Usage: bash website/_demo/run.sh   (human output is forced with a pseudo-TTY via `script`)
set -u
STET="bun $HOME/Development/stet/src/cli.ts"
D=$(mktemp -d)/acme-brain
mkdir -p "$D"/{pricing,policies,faq,team,onboarding}
cat > "$D/pricing/pro-plan.md" <<'M'
---
title: Pro plan price
stet:
  status: checked
  source: https://acme.com/pricing
  checked_by: person:anna@acme.com
  checked_on: 2026-10-02
  expires: 2026-11-01
  risk: high
  owner: anna@acme.com
---
Pro plan: USD 49 per month.
M
cat > "$D/policies/refunds.md" <<'M'
---
title: Refund policy
stet:
  status: checked
  source: https://acme.com/terms#refunds
  checked_by: agent:claude
  checked_on: 2026-11-20
  expires: 2026-12-20
  risk: high
  owner: anna@acme.com
---
Refunds within 30 days, no questions asked.
M
cat > "$D/faq/hours.md" <<'M'
---
title: Office hours
stet:
  status: checked
  source: https://acme.com/contact
  checked_by: agent:claude
  checked_on: 2026-11-15
  expires: 2027-02-13
  subject: office-hours
  value: "9-17"
---
We answer the phone from 9 to 17, Monday to Friday.
M
cat > "$D/team/office.md" <<'M'
---
title: Office
stet:
  status: checked
  source: team/handbook.pdf
  checked_by: agent:claude
  checked_on: 2026-11-10
  expires: 2027-02-08
  subject: office-hours
  value: "8-16"
---
The office is open from 8 to 16.
M
cat > "$D/onboarding/tools.md" <<'M'
---
title: Onboarding tools
stet:
  status: checked
  source: https://wiki.acme.com/tools
  checked_by: agent:claude
  checked_on: 2026-11-12
  expires: 2027-02-10
---
OUTDATED: we moved from Trello to Linear in October.
New hires get a Trello account on day one.
M
HERE=$(cd "$(dirname "$0")" && pwd); cd "$D"
t() { echo; echo "\$ stet $*"; python3 -I "$HERE/tty.py" $STET "$@"; echo "[exit $?]"; }
case "${1:-all}" in
  all)
    t check
    echo; echo '$ stet check --json | jq ".findings[2]"'; $STET check --json | jq '.findings[2]'; echo "[exit ${PIPESTATUS[0]}]"
    t init
    t renew
    t attest pricing/pro-plan.md --by agent:claude --result confirmed --source https://acme.com/pricing --evidence "matches the live pricing page" --risk high --owner anna@acme.com
    t sign pricing/pro-plan.md --by person:anna@acme.com
    export STET_AGENT=agent:claude-code
    t search "pro plan price"
    t get policies/refunds.md
    t receipts
    t receipts verify
    ;;
esac
echo; echo "demo dir: $D"
