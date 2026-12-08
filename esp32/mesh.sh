#!/bin/bash
# Mesh test: emulated ESP32s, Linux C peers and Node Hyperswarm peers, each behind its own
# NAT, all join one topic as client+server and greet every peer they connect to.
#   esp32/mesh.sh <esp32 count> [seconds] [out_dir]
# Peers: ESP32 k behind router r<10+k> (NAT type alternates consistent/random),
# C peers in h1 (consistent) and h3 (random), Node peers in h2 (consistent) and h4 (random).
N=${1:-4} SECS=${2:-90} OUT=${3:-/tmp/hs-mesh}
REFRESH=${REFRESH:-15000}
cd "$(dirname "$0")/.."
T=tests/nat
rm -rf "$OUT"; mkdir -p "$OUT"
pkill -f qemu-system-xtensa 2>/dev/null
$T/netns.sh down 2>/dev/null
$T/netns.sh up
$T/netns.sh peer 1 consistent; $T/netns.sh peer 2 consistent; $T/netns.sh peer 3 random; $T/netns.sh peer 4 random
BS=$(NODES=${NODES:-20} $T/dht.sh "$OUT/dht.log")
echo "bootstrap $BS"
: > "$OUT/nat.txt"
for k in $(seq 1 "$N"); do
  t=consistent; [ $((k % 3)) -eq 0 ] && t=random
  $T/netns.sh esp $((10 + k)) $t
  echo "esp$k $t" >> "$OUT/nat.txt"
done
printf 'c1 consistent\nnode2 consistent\nc3 random\nnode4 random\n' >> "$OUT/nat.txt"
for k in $(seq 1 "$N"); do
  esp32/run_node.sh $((10 + k)) "swarm $BS mesh $SECS esp$k $REFRESH" "$OUT/esp$k.log" $((SECS + 60)) &
done
sleep 8 # let the emulated boards boot
ip netns exec h1 env HS_SWARM_REFRESH=$REFRESH timeout $((SECS + 20)) build/hs_cli swarm "$BS" mesh "$SECS" c1 > "$OUT/c1.log" 2>&1 &
ip netns exec h3 env HS_SWARM_REFRESH=$REFRESH timeout $((SECS + 20)) build/hs_cli swarm "$BS" mesh "$SECS" c3 > "$OUT/c3.log" 2>&1 &
ip netns exec h2 env BOOTSTRAP="$BS" TOPIC=mesh SECONDS="$SECS" SEED=node2 REFRESH_MS=$REFRESH node tests/node/swarm.js > "$OUT/node2.log" 2>&1 &
ip netns exec h4 env BOOTSTRAP="$BS" TOPIC=mesh SECONDS="$SECS" SEED=node4 REFRESH_MS=$REFRESH node tests/node/swarm.js > "$OUT/node4.log" 2>&1 &
sleep $((SECS + 15))
for k in $(seq 1 "$N"); do for i in $(seq 1 60); do grep -aq SWARM_SUMMARY "$OUT/esp$k.log" && break; sleep 1; done; done
# key -> name map
declare -A NAME
for f in "$OUT"/*.log; do
  n=$(basename "$f" .log); [ "$n" = dht ] && continue
  k=$(grep -a SWARM_KEY "$f" | head -1 | awk '{print $2}' | tr -d '\r')
  [ -n "$k" ] && NAME[$k]=$n
done
total=0; pairs=0
names=$(awk '{print $1}' "$OUT/nat.txt")
for a in $names; do
  got=""
  for k in $(grep -a SWARM_DATA "$OUT/$a.log" | awk '{print $2}' | tr -d '\r' | sort -u); do got="$got ${NAME[$k]:-?}"; done
  cnt=$(echo $got | wc -w)
  printf '%-7s %-11s heard from %2d: %s\n' "$a" "$(grep "^$a " "$OUT/nat.txt" | awk '{print $2}')" "$cnt" "$got"
  total=$((total + cnt))
done
peers=$(echo $names | wc -w)
# random<->random pairs cannot connect (unsupported by HyperDHT)
nr=$(grep -c random "$OUT/nat.txt")
expect=$(( peers * (peers - 1) - nr * (nr - 1) ))
echo "MESH peers=$peers hellos_received=$total expected_max=$expect (excludes random<->random)"
echo "connect failures by reason:"; grep -ah SWARM_FAIL "$OUT"/*.log | tr -d '\r' | awk '{print $3}' | sort | uniq -c
grep -ah HS_HEAP "$OUT"/esp*.log | tr -d '\r' | grep -o 'min=[0-9]*' | cut -d= -f2 | sort -n | head -1 | sed 's/^/esp32 heap min=/'
pkill -f qemu-system-xtensa
