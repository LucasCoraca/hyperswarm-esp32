#!/bin/bash
# Scale test: N emulated ESP32 servers and N emulated ESP32 clients, each behind its own
# emulated NAT, plus a Node HyperDHT testnet. Client k connects to server k; all clients
# start at the same time. Needs root and a built esp32/hs-node.
#   esp32/scale.sh <pairs> [bytes] [out_dir]
# NAT types alternate: pair k uses (server, client) = (consistent, consistent),
# (random, consistent), (consistent, random), ... (never random on both sides).
P=${1:-4} BYTES=${2:-50000} OUT=${3:-/tmp/hs-scale}
cd "$(dirname "$0")/.."
T=tests/nat
rm -rf "$OUT"; mkdir -p "$OUT"
pkill -f qemu-system-xtensa 2>/dev/null
$T/netns.sh down 2>/dev/null
$T/netns.sh up
BS=$(NODES=${NODES:-20} $T/dht.sh "$OUT/dht.log")
echo "bootstrap $BS"
types=(consistent consistent random consistent consistent random)
for k in $(seq 1 "$P"); do
  i=$(( (k - 1) % 3 ))
  $T/netns.sh esp $((10 + k)) "${types[$((2 * i))]}"
  $T/netns.sh esp $((50 + k)) "${types[$((2 * i + 1))]}"
  echo "pair $k: server r$((10 + k)) ${types[$((2 * i))]}, client r$((50 + k)) ${types[$((2 * i + 1))]}" >> "$OUT/pairs.txt"
done
t0=$(date +%s)
for k in $(seq 1 "$P"); do
  esp32/run_node.sh $((10 + k)) "listen $BS esp-srv-$k" "$OUT/srv$k.log" 600 &
done
for k in $(seq 1 "$P"); do
  for i in $(seq 1 240); do grep -aq LISTENING "$OUT/srv$k.log" 2>/dev/null && break; sleep 0.5; done
done
echo "servers listening after $(( $(date +%s) - t0 ))s: $(grep -al LISTENING "$OUT"/srv*.log | wc -l)/$P"
t1=$(date +%s)
for k in $(seq 1 "$P"); do
  pk=$(grep -a LISTENING "$OUT/srv$k.log" | awk '{print $2}' | tr -d '\r')
  esp32/run_node.sh $((50 + k)) "connect $BS $pk $BYTES" "$OUT/cli$k.log" 240 &
done
for k in $(seq 1 "$P"); do
  for i in $(seq 1 480); do grep -aq HS_DONE "$OUT/cli$k.log" 2>/dev/null && break; sleep 0.5; done
done
echo "clients done after $(( $(date +%s) - t1 ))s"
ok=0
for k in $(seq 1 "$P"); do
  r=$(grep -a "RESULT" "$OUT/cli$k.log" | head -1 | tr -d '\r')
  h=$(grep -a "HS_DONE" "$OUT/cli$k.log" | tr -d '\r' | grep -o 'heap_min=[0-9]*')
  echo "pair $k ($(sed -n "${k}p" "$OUT/pairs.txt" | cut -d: -f2)): $r $h"
  echo "$r" | grep -q "RESULT OK" && ok=$((ok + 1))
done
echo "SCALE pairs=$P ok=$ok/$P"
grep -ah "connect_ms" "$OUT"/cli*.log | grep -o 'connect_ms=[0-9]*' | cut -d= -f2 | sort -n | awk '{a[NR]=$1} END {if (NR) print "connect_ms min=" a[1] " median=" a[int((NR+1)/2)] " max=" a[NR]}'
grep -ah HS_HEAP "$OUT"/srv*.log | tr -d '\r' | grep -o 'min=[0-9]*' | cut -d= -f2 | sort -n | head -1 | sed 's/^/server heap min=/'
pkill -f qemu-system-xtensa
