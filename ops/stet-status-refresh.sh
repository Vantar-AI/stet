#!/usr/bin/env bash
# Re-sign the Stet registry revocation list with the STATUS key and publish stet.vantar.xyz.
# Target: matproof-prod, every 12 h via /opt/cron-jobs/runner.sh (Uptime Kuma push on success).
# NOT deployed yet: plan-status-key.md, KEY-MANAGEMENT.md. The status key can sign only the revocation list.
#
# Needs on the server (set up by Malte, see ops/ROOT-CEREMONY.md step 6):
#   STET_REG     checkout of the stet-registry repo (deploy key with push rights)
#   STET_CLI     stet CLI >= 0.24 (npm i -g @stetdev/stet@0.24.x, or a pinned file)
#   STET_STATUS_KEY  status private key, mode 0600, owner root
#   CLOUDFLARE_API_TOKEN  Workers deploy for the registry worker only (scoped token)
#   STET_REG_BRANCH  default main
#   STET_MAX_LEFT_OUT  default 1: with more broken or missing certificate files the job publishes nothing
#   STET_HEAD_FILE  default /var/lib/stet/status-log-head.json: the head of the last log that this job published.
#                   registry verify writes it when the registry is good. It stays outside the checkout, so an older state that somebody pushes is refused. Never delete it to
#                   make the job go on, unless the issuer started a new log on purpose.
#   STET_FUTURE_LINES  log lines with a wrong, later date that the operator knows of (registry verify names them)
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
HEAD_FILE="${STET_HEAD_FILE:-/var/lib/stet/status-log-head.json}"
mkdir -p "$(dirname "$HEAD_FILE")"
URL="https://stet.vantar.xyz/v1/revoked.json"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

# In a folder that only root can write: in /run/lock any local user could make the file first and hold the lock.
# A run that is skipped is not a good run (exit 75, "try again later"): a lock that never ends must reach the monitor.
install -d -m 0700 /run/stet
exec 9>/run/stet/status-refresh.lock
flock -n 9 || { log "FAIL: skipped, another run holds the lock"; exit 75; }

cd "$STET_REG"
# Start from the pushed state every run (review S-003): a failed run must never block the next one. This checkout is
# only for this job; the issuer pushes issue/renew/revoke from its own machine.
reset_to_origin() { git fetch -q origin "$BRANCH" && git reset -q --hard "origin/$BRANCH" && git clean -fdq -- state dist; }
reset_to_origin
trap 'log "FAIL at line $LINENO"; reset_to_origin || true' ERR
DEPLOY_ERR=$(mktemp)
SAID=$(mktemp) # without a terminal, stet writes the reason of a refusal as JSON to stdout: it goes into the log
trap 'rm -f "$DEPLOY_ERR" "$SAID"' EXIT

# Review R-003, P-003: push first, then deploy exactly the commit that is on origin. If the issuer pushes in between
# (before the deploy or during it), start again from the issuer's state, so the newest state is what goes live.
MAX_LEFT_OUT=${STET_MAX_LEFT_OUT:-1}
[[ "$MAX_LEFT_OUT" =~ ^[0-9]{1,4}$ ]] || { log "FAIL: STET_MAX_LEFT_OUT must be a number from 0 to 9999, got '$MAX_LEFT_OUT'"; exit 1; }
DONE=""
for attempt in 1 2 3; do
  [[ $attempt == 1 ]] || reset_to_origin
  # refresh-status refuses when a line of the log does not verify, when the log revokes a serial the list lacks (state out of sync), when the log is older than
  # the one of the last run, and when a new log line or the stored list is by a key that is not valid today. If you did
  # not write that line, restore the state, do not sign. The message says what a person does on the issuer's machine.
  "$STET_CLI" issuer refresh-status --key "$STET_STATUS_KEY" --state state --head-file "$HEAD_FILE" --next-update "$NEXT_UPDATE" >"$SAID" || { log "FAIL: refresh-status: $(tail -c 2000 "$SAID" | tr -d "\n")"; false; }
  # A certificate that cannot be shown, or whose file is missing, is left out by the build (exit 1, named in
  # `skipped`). The new revocation list must go live all the same, so the job goes on for a few and fails at the end.
  # More of them mean a broken state folder: publishing it would take good certificates off the registry.
  BUILT=$("$STET_CLI" issuer registry build --state state --out dist --url https://stet.vantar.xyz --json) || true
  LEFT_OUT=$(node -e 'const r=JSON.parse(process.argv[1]);if(!Array.isArray(r.skipped))process.exit(1);console.log(r.skipped.map((s)=>s.serial).join(","))' "$BUILT")
  LEFT_OUT_N=$(node -e 'console.log(JSON.parse(process.argv[1]).skipped.length)' "$BUILT")
  [[ -z "$LEFT_OUT" ]] || log "WARN: left out of the registry, repair the issuer state: $LEFT_OUT"
  if ((LEFT_OUT_N > 10#$MAX_LEFT_OUT)); then log "FAIL: $LEFT_OUT_N certificates left out, more than STET_MAX_LEFT_OUT: nothing published"; exit 1; fi
  "$STET_CLI" issuer registry verify dist --head-file "$HEAD_FILE" ${LEFT_OUT:+--left-out "$LEFT_OUT"} ${STET_FUTURE_LINES:+--future-lines "$STET_FUTURE_LINES"} >"$SAID" || { log "FAIL: registry verify: $(tail -c 2000 "$SAID" | tr -d "\n")"; false; }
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
# The list is live. The run still fails, so that the monitor calls until the state is repaired.
[[ -z "$LEFT_OUT" ]] || { log "FAIL: published without $LEFT_OUT: repair the issuer state"; exit 1; }
