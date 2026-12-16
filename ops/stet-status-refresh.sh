#!/usr/bin/env bash
# Re-sign the Stet registry revocation list with the STATUS key and publish stet.vantar.xyz.
# Target: matproof-prod, every 12 h via /opt/cron-jobs/runner.sh (Uptime Kuma push on success).
# NOT deployed yet: plan-status-key.md, KEY-MANAGEMENT.md. The status key can sign only the revocation list.
#
# Needs on the server (set up by Malte, see ops/ROOT-CEREMONY.md step 6):
#   STET_REG     checkout of the stet-registry repo (deploy key with push rights)
#   STET_CLI     stet CLI >= 0.20 (npm i -g @stetdev/stet@0.20.x, or a pinned file)
#   STET_STATUS_KEY  status private key, mode 0600, owner root
#   CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID  Workers deploy for the registry worker only
set -euo pipefail
: "${STET_REG:?}" "${STET_CLI:?}" "${STET_STATUS_KEY:?}" "${CLOUDFLARE_API_TOKEN:?}"
NEXT_UPDATE="${STET_NEXT_UPDATE:-48h}"
URL="https://stet.vantar.xyz/v1/revoked.json"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

exec 9>/tmp/stet-status-refresh.lock
flock -n 9 || { log "skip: another run"; exit 0; }

cd "$STET_REG"
git diff --quiet -- state || { log "FAIL: uncommitted changes in state/"; exit 1; }
# The issuer pushes issue/renew/revoke from its machine; take those first.
git pull -q --ff-only

# refresh-status refuses when the log revokes a serial the list lacks (state out of sync).
"$STET_CLI" issuer refresh-status --key "$STET_STATUS_KEY" --state state --next-update "$NEXT_UPDATE" >/dev/null
"$STET_CLI" issuer registry build --state state --out dist --url https://stet.vantar.xyz >/dev/null
"$STET_CLI" issuer registry verify dist >/dev/null
echo "/  https://www.vantar.xyz/stet/verify  302" > dist/_redirects

if ! npx --yes wrangler@4 deploy >/dev/null 2>/tmp/stet-status-deploy.err; then
  git checkout -q -- state dist && git clean -fdq -- state dist
  log "FAIL: wrangler deploy (see /tmp/stet-status-deploy.err), state reset"
  exit 1
fi

LOCAL_SIG=$(node -e 'console.log(JSON.parse(require("fs").readFileSync("state/revoked.json")).sig)')
sleep 5
LIVE_SIG=$(curl -fsS -m 20 -H 'Cache-Control: no-cache' "$URL" | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{try{console.log(JSON.parse(s).sig)}catch{console.log("")}})')
[[ "$LOCAL_SIG" == "$LIVE_SIG" ]] || { log "FAIL: live list is not the new one"; exit 1; }

git add state dist && git commit -qm "registry: status refresh ($(date -u +%FT%H))" && git push -q
log "ok: re-signed with the status key, next_update in $NEXT_UPDATE"
