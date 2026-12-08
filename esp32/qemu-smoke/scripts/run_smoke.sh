#!/usr/bin/env bash
# Build (if needed), merge flash image, start host UDP echo server, boot in QEMU (slirp), check result.
# Usage: scripts/run_smoke.sh [timeout_s]
set -u
cd "$(dirname "$0")/.."
TMO=${1:-60}
. /opt/esp/env.sh || exit 1
[ -f build/qemu_smoke.bin ] || idf.py build >/dev/null || exit 1
(cd build && esptool --chip esp32 merge-bin --pad-to-size 4MB -o flash.bin @flash_args >/dev/null 2>&1) || exit 1
python3 scripts/udp_echo.py 0.0.0.0 3333 "$TMO" > build/host_udp.log 2>&1 &
LPID=$!
sleep 0.5
T0=$(date +%s.%N)
timeout "$TMO" qemu-system-xtensa -nographic -machine esp32 \
  -drive file=build/flash.bin,if=mtd,format=raw \
  -nic user,model=open_eth -serial mon:stdio </dev/null 2>&1 | \
  while IFS= read -r line; do
    printf '%s\n' "$line"
    case "$line" in
      *SMOKE_GOT_IP*) echo "[host] boot->IP wall time: $(echo "$(date +%s.%N) - $T0" | bc) s";;
      *SMOKE_UDP_ECHO_OK*|*SMOKE_UDP_ECHO_FAIL*) pkill -f "qemu-system-xtensa.*build/flash.bin"; break;;
    esac
  done > build/qemu.log
kill $LPID 2>/dev/null
echo "--- device log (filtered) ---"; grep -E 'SMOKE|boot->IP|eth|esp_netif' build/qemu.log
echo "--- host listener ---"; cat build/host_udp.log
grep -q SMOKE_UDP_ECHO_OK build/qemu.log && grep -q RECV build/host_udp.log && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
