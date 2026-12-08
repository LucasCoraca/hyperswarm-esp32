#!/bin/bash
# (Re)starts the Node HyperDHT testnet inside netns "pub" (10.0.0.2:49737). Prints the bootstrap.
LOG=${1:-/tmp/hs-pub-dht.log}
for p in $(ip netns pids pub 2>/dev/null); do kill "$p" 2>/dev/null; done
sleep 0.3
cd "$(dirname "$0")/../.."
ip netns exec pub env HOST=10.0.0.2 PORT=49737 NODES=${NODES:-10} node tests/node/testnet.js > "$LOG" 2>&1 &
for i in $(seq 1 40); do grep -q server "$LOG" && break; sleep 0.25; done
grep -o '"bootstrap":"[^"]*"' "$LOG" | cut -d'"' -f4
