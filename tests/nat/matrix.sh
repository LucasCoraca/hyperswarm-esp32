#!/bin/bash
# Builds the netns NAT testbed and runs every client/server implementation pair across
# NAT types. Needs root. Usage: tests/nat/matrix.sh [rounds]
ROUNDS=${1:-1}
cd "$(dirname "$0")/../.."
T=tests/nat
$T/netns.sh down 2>/dev/null
$T/netns.sh up
$T/netns.sh peer 1 consistent; $T/netns.sh peer 2 consistent
$T/netns.sh peer 3 random;     $T/netns.sh peer 4 random
$T/netns.sh peer 5 open
LOG=$(mktemp)
ip netns exec pub env HOST=10.0.0.2 NODES=10 node tests/node/testnet.js > "$LOG" 2>&1 &
for i in $(seq 1 40); do grep -q bootstrap "$LOG" && break; sleep 0.25; done
BS=$(grep -o '"bootstrap":"[^"]*"' "$LOG" | cut -d'"' -f4)
sleep 2
declare -A NAME=([h1]=consistent [h2]=consistent [h3]=random [h4]=random [h5]=open)
pass=0; fail=0
for r in $(seq 1 "$ROUNDS"); do
  for pair in "h1 h2" "h1 h3" "h3 h1" "h3 h4" "h5 h1" "h1 h5"; do
    set -- $pair; c=$1 s=$2
    for impl in "c c" "c node" "node c" "node node"; do
      set -- $impl
      line=$($T/case.sh "$BS" "$1" "$c" "$2" "$s" | grep CASE)
      printf '%-12s -> %-12s %-28s %s\n' "${NAME[$c]}" "${NAME[$s]}" "$(echo "$line" | cut -d' ' -f2-4)" "$(echo "$line" | cut -d' ' -f5-)"
      if echo "$line" | grep -q " OK "; then pass=$((pass+1)); else fail=$((fail+1)); fi
    done
  done
done
echo "passed=$pass failed=$fail (random<->random is expected to fail: unsupported by HyperDHT)"
$T/netns.sh down
rm -f "$LOG"
