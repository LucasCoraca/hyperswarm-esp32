#!/bin/bash
# Boots the hs-node firmware in QEMU inside router namespace r<n> (see tests/nat/netns.sh esp)
# and sends it one command line once it has an IP address.
#   run_node.sh <n> "<command>" <logfile> [timeout_s]
# TAP=tapK selects the TAP inside r<n> (default tap0; see netns.sh home for several per router).
# Exits when the firmware prints HS_DONE (client) or at the timeout (server).
N=$1 CMD=$2 LOG=$3 TMO=${4:-90}
DIR=$(cd "$(dirname "$0")/hs-node" && pwd)
WORK=$(mktemp -d)
cp "$DIR/build/flash.bin" "$WORK/flash.bin"
mkfifo "$WORK/in"
QEMU=${QEMU:-$(ls /opt/esp/tools/tools/qemu-xtensa/*/qemu/bin/qemu-system-xtensa | head -1)}
TAP=${TAP:-tap0}
K=${TAP#tap}
MAC=$(printf '02:00:00:%02x:%02x:%02x' "$K" $((N / 256)) $((N % 256)))
exec 3<>"$WORK/in"
timeout "$TMO" ip netns exec "r$N" "$QEMU" -nographic -machine esp32 -m 4M \
  -drive file="$WORK/flash.bin",if=mtd,format=raw \
  -nic tap,ifname=$TAP,script=no,downscript=no,model=open_eth,mac="$MAC" \
  -serial stdio -monitor none <&3 > "$LOG" 2>&1 &
QPID=$!
for i in $(seq 1 $((TMO * 4))); do grep -q HS_READY "$LOG" && break; kill -0 $QPID 2>/dev/null || break; sleep 0.25; done
echo "$CMD" >&3
while kill -0 $QPID 2>/dev/null; do
  grep -q HS_DONE "$LOG" && { kill $QPID; break; }
  sleep 0.5
done
wait $QPID 2>/dev/null
exec 3>&-
rm -rf "$WORK"
