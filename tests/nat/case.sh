#!/bin/bash
# One connection test on the netns testbed.
#   case.sh <bootstrap> <client: c|node> <client-ns> <server: c|node> <server-ns> [bytes]
# Prints: CASE <desc> OK|FAIL <details>
BS=$1 CI=$2 CNS=$3 SI=$4 SNS=$5 BYTES=${6:-100000}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${HS_BIN:-$ROOT/build/hs_cli}
LOG=$(mktemp)
SEED="seed-$SNS-$SI-$RANDOM"
if [ "$SI" = c ]; then
  ip netns exec "$SNS" timeout 120 "$BIN" listen "$BS" "$SEED" > "$LOG" 2>&1 &
else
  ip netns exec "$SNS" env BOOTSTRAP="$BS" SEED="$SEED" timeout 120 node "$ROOT/tests/node/testnet.js" > "$LOG" 2>&1 &
fi
SPID=$!
PK=""
for i in $(seq 1 60); do
  PK=$(grep -oE 'LISTENING [0-9a-f]{64}|"server":"[0-9a-f]{64}' "$LOG" | grep -oE '[0-9a-f]{64}' | head -1)
  [ -n "$PK" ] && break
  sleep 0.25
done
desc="$CI@$CNS -> $SI@$SNS"
if [ -z "$PK" ]; then echo "CASE $desc FAIL server-did-not-listen"; kill $SPID 2>/dev/null; cat "$LOG"; rm -f "$LOG"; exit 1; fi
if [ "$CI" = c ]; then
  out=$(HS_RUN_MS=40000 ip netns exec "$CNS" timeout 50 "$BIN" connect "$BS" "$PK" "$BYTES" 2>&1 | grep RESULT | head -1)
else
  out=$(ip netns exec "$CNS" env BOOTSTRAP="$BS" CLIENT_TO="$PK" BYTES="$BYTES" timeout 50 node "$ROOT/tests/node/testnet.js" 2>&1 | grep result | tail -1)
fi
pkill -P $SPID 2>/dev/null; kill $SPID 2>/dev/null
if echo "$out" | grep -qE 'RESULT OK|"result":"OK"'; then echo "CASE $desc OK $out"; rc=0; else echo "CASE $desc FAIL $out"; rc=1; fi
rm -f "$LOG"
exit $rc
