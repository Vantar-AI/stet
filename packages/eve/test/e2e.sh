#!/bin/bash
# The real thing: pack the extension, build test/app with eve, run it on Postgres, compare the receipts.
# Needs Node 24, bun and TEST_PG (an empty database, or one for tests only). Uses port 4611.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${TEST_PG:?set TEST_PG to a test database}"
npm run build >/dev/null 2>&1
W=$(mktemp -d); trap 'kill ${S:-} 2>/dev/null || true; rm -rf "$W"' EXIT
npm pack --silent --ignore-scripts --pack-destination "$W" >/dev/null
cp -R test/app "$W/app"; cd "$W/app"
npm i --no-audit --no-fund --silent --prefer-offline "$W"/stetdev-eve-*.tgz "eve@${EVE:-1.28.0}"
npm i -D --no-audit --no-fund --silent --prefer-offline typescript@7 @types/node@24
echo "eve $(node -p 'require("./node_modules/eve/package.json").version')"; npx tsc -p . # the types as a user sees them
sed -i.bak "s#example.com/test-app#example.com/test-app-$$#" agent/mandate.json
export EVE_TELEMETRY_DISABLED=1 STET_DATABASE_URL=$TEST_PG BANK=$W/bank.log
STET_KEY=$(node -e 'console.log(Buffer.from(require("crypto").generateKeyPairSync("ed25519").privateKey.export({type:"pkcs8",format:"pem"})).toString("base64"))'); export STET_KEY
npx @stetdev/eve check; npx eve build >"$W/build.log" 2>&1 || { tail -20 "$W/build.log"; exit 1; }
touch "$BANK"; npx eve start --port 4611 >"$W/start.log" 2>&1 & S=$!
for _ in $(seq 60); do curl -s -o /dev/null localhost:4611/ && break; sleep .25; done
node flows.mjs
npx @stetdev/eve export --to "$W/out" >/dev/null
got=$(cat "$W"/out/.stet/receipts/*.jsonl | node -e 'console.log(require("fs").readFileSync(0,"utf8").trim().split("\n").map(JSON.parse).map((r)=>[r.tool,r.outcome,r.amount??"-",r.decision].join(" ")).sort().join("\n"))')
want='payer ok - allow
prog ok - allow
prog ok - allow
prog ok - allow
prog ok - ask
prog ok - ask
read_order ok - ask
refund_auth ok 20.01 allow
refund_auth ok 20.10 allow
refund_auth ok 40.02 ask
refund_auth ok 40.13 ask
refund_auth ok 7.11 allow
refund_auth unknown 40.03 ask
refund_charge ok 1.04 allow
refund_charge ok 11.07 allow
refund_charge ok 12.09 allow
refund_charge ok 41.05 ask
refund_charge ok 42.08 ask
refund_charge ok 5.12 allow
slow ok 21.10 allow
slow ok 9.11 allow'
[ "$got" = "$want" ] && [ "$(wc -l <"$BANK")" -eq 15 ] && echo "e2e ok: 21 calls, 21 receipts, 15 at the bank" || { echo "WRONG:"; echo "$got"; cat "$BANK"; tail -20 "$W/start.log"; exit 1; }
