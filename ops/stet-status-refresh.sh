#!/usr/bin/env bash
# Re-sign the Stet registry revocation list with the STATUS key and publish stet.vantar.xyz.
# Target: matproof-prod, every 12 h via /opt/cron-jobs/runner.sh (Uptime Kuma push on success).
# NOT deployed yet: plan-status-key.md, KEY-MANAGEMENT.md. The status key can sign only the revocation list.
#
# Needs on the server (set up by Malte, see ops/ROOT-CEREMONY.md step 6):
#   STET_REG     checkout of the stet-registry repo (deploy key with push rights)
#   STET_CLI     stet CLI >= 0.20 (npm i -g @stetdev/stet@0.20.x, or a pinned file)
#   STET_STATUS_KEY  status private key, mode 0600, owner root
#   CLOUDFLARE_API_TOKEN  Workers deploy for the registry worker only (scoped token)
#   STET_REG_BRANCH  default main
#
# After `stet issuer revoke` on the issuer machine: push the state, then run this job once by hand
# (runner.sh), so the new revocation is live at once and not at the next 12 h run.
set -euo pipefail
: "${STET_REG:?}" "${STET_CLI:?}" "${STET_STATUS_KEY:?}" "${CLOUDFLARE_API_TOKEN:?}"
BRANCH="${STET_REG_BRANCH:-main}"
# Pinned (review S-004): this host holds the status key, so no floating install. Change only on purpose.
WRANGLER="wrangler@4.175.0"
umask 077
NEXT_UPDATE="${STET_NEXT_UPDATE:-48h}"
URL="https://stet.vantar.xyz/v1/revoked.json"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

exec 9>/run/lock/stet-status-refresh.lock
flock -n 9 || { log "skip: another run"; exit 0; }

cd "$STET_REG"
# Start from the pushed state every run (review S-003): a failed run must never block the next one. This checkout is
# only for this job; the issuer pushes issue/renew/revoke from its own machine.
reset_to_origin() { git fetch -q origin "$BRANCH" && git reset -q --hard "origin/$BRANCH" && git clean -fdq -- state dist; }
reset_to_origin
trap 'log "FAIL at line $LINENO"; reset_to_origin || true' ERR
DEPLOY_ERR=$(mktemp)
trap 'rm -f "$DEPLOY_ERR"' EXIT

# Review R-003, P-003: push first, then deploy exactly the commit that is on origin. If the issuer pushes in between
# (before the deploy or during it), start again from the issuer's state, so the newest state is what goes live.
DONE=""
for attempt in 1 2 3; do
  [[ $attempt == 1 ]] || reset_to_origin
  # refresh-status refuses when the log revokes a serial the list lacks (state out of sync).
  "$STET_CLI" issuer refresh-status --key "$STET_STATUS_KEY" --state state --next-update "$NEXT_UPDATE" >/dev/null
  "$STET_CLI" issuer registry build --state state --out dist --url https://stet.vantar.xyz >/dev/null
  "$STET_CLI" issuer registry verify dist >/dev/null
  echo "/  https://www.vantar.xyz/stet/verify  302" > dist/_redirects
  git add state dist && git commit -qm "registry: status refresh ($(date -u +%FT%H))"
  if ! git push -q origin "HEAD:$BRANCH"; then log "push lost against a newer issuer push (attempt $attempt)"; continue; fi
  PUSHED=$(git rev-parse HEAD)
  git fetch -q origin "$BRANCH"
  [[ "$(git rev-parse "origin/$BRANCH")" == "$PUSHED" ]] || { log "origin moved before deploy (attempt $attempt)"; continue; }
  npx --yes "$WRANGLER" deploy >/dev/null 2>"$DEPLOY_ERR" || { log "FAIL: wrangler deploy: $(tail -3 "$DEPLOY_ERR")"; false; }
  git fetch -q origin "$BRANCH"
  [[ "$(git rev-parse "origin/$BRANCH")" == "$PUSHED" ]] || { log "origin moved during deploy (attempt $attempt)"; continue; }
  DONE=1
  break
done
[[ -n "$DONE" ]] || { log "FAIL: no stable deploy after 3 tries"; false; }

LOCAL_SIG=$(node -e 'console.log(JSON.parse(require("fs").readFileSync("state/revoked.json")).sig)')
sleep 5
# A failed live check is not a failed run (review P-006): warn only.
LIVE_SIG=$( { curl -fsS -m 20 -H 'Cache-Control: no-cache' "$URL" || true; } | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{try{console.log(JSON.parse(s).sig)}catch{console.log("")}})')
# CDN lag is not a failure of the list: warn, the next run checks again.
[[ "$LOCAL_SIG" == "$LIVE_SIG" ]] || log "WARN: live list is not the new one yet (cache?)"
log "ok: re-signed with the status key, next_update in $NEXT_UPDATE"
