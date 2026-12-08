#!/bin/bash
# Home network scenario: LAN + Internet, then the home's Internet uplink goes down and comes back.
#   esp32/home.sh [out_dir]
#
# Home (router r1, NAT): esp1 esp2 esp3 (emulated ESP32s), hostc (C peer), hostn (Node peer)
# Away: away (C peer behind r2), phone (Node peer behind r3), reaching home over the Internet
#
#   t=0    everyone joins topic "home" (esp3 waits)
#   t=60   home uplink cut
#   t=80   esp3 boots and joins (no Internet)
#   t=100  hostc restarts (no Internet)
#   t=150  uplink restored
#   t=240  end
# Snapshots at t=55 (all online), t=145 (outage), t=235 (restored) list who each peer has a
# live connection to (heard from in the last 12 s).
OUT=${1:-/tmp/hs-home}
REFRESH=${REFRESH:-15000}
cd "$(dirname "$0")/.."
T=tests/nat
rm -rf "$OUT"; mkdir -p "$OUT"
pkill -f qemu-system-xtensa 2>/dev/null
$T/netns.sh down 2>/dev/null
$T/netns.sh up
$T/netns.sh home 1 consistent 3 2
$T/netns.sh peer 2 consistent
$T/netns.sh peer 3 consistent
BS=$(NODES=${NODES:-20} $T/dht.sh "$OUT/dht.log")
echo "bootstrap $BS"
START=$(date +%s)
at() { while [ $(( $(date +%s) - START )) -lt "$1" ]; do sleep 0.5; done; }
csw() { # <netns> <seconds> <name>
  ip netns exec "$1" timeout $(( $2 + 20 )) build/hs_cli swarm "$BS" home "$2" "$3" "$REFRESH" >> "$OUT/$3.log" 2>&1
}
nsw() { # <netns> <seconds> <name>
  ip netns exec "$1" env BOOTSTRAP="$BS" TOPIC=home SECONDS="$2" SEED="$3" REFRESH_MS="$REFRESH" \
    timeout $(( $2 + 20 )) node tests/node/swarm.js >> "$OUT/$3.log" 2>&1
}
esp() { # <tap> <seconds> <name>
  TAP=$1 esp32/run_node.sh 1 "swarm $BS home $2 $3 $REFRESH" "$OUT/$3.log" $(( $2 + 40 ))
}
snap() { # <label>
  for f in "$OUT"/*.log; do
    n=$(basename "$f" .log); [ "$n" = dht ] && continue
    # complete status lines only (the emulator's driver can interleave a warning into a line)
    line=$(tr -d '\r' < "$f" | grep -aE '^SWARM_STATUS t=[0-9]+ open=[0-9]+ lan_rx=[0-9]+ lan_connects=[0-9]+ dht_nodes=[0-9]+( [0-9a-f]{8}:-?[0-9]+)*$' | tail -1)
    echo "$1 $n $line"
  done >> "$OUT/snapshots.txt"
}

esp tap0 245 esp1 &
esp tap1 245 esp2 &
sleep 6 # QEMU boot
csw h1x1 94 hostc &
nsw h1x2 234 hostn &
csw h2 234 away &
nsw h3 234 phone &

# timeline: everyone's latest status every 5 s
( for s in $(seq 5 5 240); do at "$s"; snap "T$s"; done ) &
at 55;  snap online;  echo "t=55 snapshot"
at 60;  $T/netns.sh cut 1; echo "t=60 home uplink cut"
at 80;  esp tap2 165 esp3 & echo "t=80 esp3 boots"
at 100; csw h1x1 145 hostc & echo "t=100 hostc restarted"
at 145; snap outage;  echo "t=145 snapshot"
at 150; $T/netns.sh restore 1; echo "t=150 uplink restored"
at 235; snap restored; echo "t=235 snapshot"
wait

# ---- report -----------------------------------------------------------------------------
declare -A NAME
for f in "$OUT"/*.log; do
  n=$(basename "$f" .log); [ "$n" = dht ] && continue
  k=$(grep -a SWARM_KEY "$f" | head -1 | awk '{print $2}' | tr -d '\r')
  [ -n "$k" ] && NAME[${k:0:8}]=$n
done
HOME_PEERS="esp1 esp2 esp3 hostc hostn"
ALL="$HOME_PEERS away phone"
expect() { # <phase> <peer>: who it should be connected to
  case "$1" in
    online)   for p in esp1 esp2 hostc hostn away phone; do [ "$p" != "$2" ] && echo "$p"; done ;;
    outage)   if [[ " $HOME_PEERS " == *" $2 "* ]]; then for p in $HOME_PEERS; do [ "$p" != "$2" ] && echo "$p"; done
              else for p in away phone; do [ "$p" != "$2" ] && echo "$p"; done; fi ;;
    restored) for p in $ALL; do [ "$p" != "$2" ] && echo "$p"; done ;;
  esac
}
total_ok=0; total_exp=0
for phase in online outage restored; do
  echo "== $phase"
  for p in $ALL; do
    [ "$phase" = online ] && [ "$p" = esp3 ] && continue
    line=$(grep "^$phase $p " "$OUT/snapshots.txt" | head -1)
    live=""
    for e in $(echo "$line" | grep -o '[0-9a-f]\{8\}:-\?[0-9]*'); do
      k=${e%%:*} age=${e##*:}
      [ "$age" -ge 0 ] && [ "$age" -le 12 ] && live="$live ${NAME[$k]:-$k}"
    done
    want=$(expect "$phase" "$p" | tr '\n' ' ')
    ok=0; missing=""
    for w in $want; do
      if [[ " $live " == *" $w "* ]]; then ok=$((ok + 1)); else missing="$missing $w"; fi
    done
    n=$(echo $want | wc -w)
    total_ok=$((total_ok + ok)); total_exp=$((total_exp + n))
    printf '  %-6s %d/%d live:%s%s\n' "$p" "$ok" "$n" "$live" "${missing:+   MISSING:$missing}"
  done
done
echo "paths of home<->home connections (LAN = 192.168.1.x):"
for p in $HOME_PEERS; do
  lan=0; wan=0
  while read -r k via; do
    [[ " $HOME_PEERS " == *" ${NAME[${k:0:8}]} "* ]] || continue
    case "$via" in via=192.168.1.*) lan=$((lan + 1));; *) wan=$((wan + 1));; esac
  done < <(grep -a SWARM_OPEN "$OUT/$p.log" | tr -d '\r' | awk '{print $2, $3}')
  echo "  $p: $lan opened over the LAN, $wan over the Internet"
done
# from the 5 s timeline: when did each peer have all of the peers it should have?
live_at() { # <T> <peer> -> names live in that sample
  local line; line=$(grep "^T$1 $2 " "$OUT/snapshots.txt" | head -1)
  for e in $(echo "$line" | grep -o '[0-9a-f]\{8\}:-\?[0-9]*'); do
    k=${e%%:*} age=${e##*:}; [ "$age" -ge 0 ] && [ "$age" -le 12 ] && echo "${NAME[$k]:-$k}"
  done
}
first_full() { # <peer> <from T> <names...>: first sample at or after T with all names live
  local p=$1 from=$2; shift 2
  for s in $(seq "$from" 5 240); do
    live=" $(live_at "$s" "$p" | tr '\n' ' ') "; ok=1
    for w in "$@"; do [[ "$live" == *" $w "* ]] || ok=0; done
    [ $ok = 1 ] && { echo "$s"; return; }
  done
  echo never
}
echo "timeline (5 s samples):"
echo "  esp3 (booted at t=80, offline) had every home peer by t=$(first_full esp3 80 esp1 esp2 hostn)"
echo "  hostc (restarted at t=100, offline) had every home peer by t=$(first_full hostc 100 esp1 esp2 esp3 hostn)"
echo "  away had every home peer again by t=$(first_full away 150 esp1 esp2 esp3 hostc hostn) (uplink restored at t=150)"
echo "  phone had every home peer again by t=$(first_full phone 150 esp1 esp2 esp3 hostc hostn)"
echo "HOME live=$total_ok/$total_exp"
grep -ah HS_HEAP "$OUT"/esp*.log | tr -d '\r' | grep -o 'min=[0-9]*' | cut -d= -f2 | sort -n | head -1 | sed 's/^/esp32 heap min=/'
pkill -f qemu-system-xtensa
