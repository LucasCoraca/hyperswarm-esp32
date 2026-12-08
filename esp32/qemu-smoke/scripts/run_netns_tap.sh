#!/usr/bin/env bash
# One emulated ESP32 behind its own NAT, built from a Linux network namespace:
#
#   root ns                     netns "$NS" (NAT router)                QEMU (inside $NS)
#   veth-$NS-h 10.200.0.1/30 <-> veth-$NS-n 10.200.0.2/30
#                                tap0 192.168.100.1/24  <-- TAP -->     open_eth, DHCP 192.168.100.x
#                                dnsmasq DHCP on tap0
#                                iptables MASQUERADE out veth-$NS-n
#
# Host UDP echo listener binds 10.200.0.1:3333 in the root ns; firmware from build-netns/
# (CONFIG_SMOKE_TARGET_HOST=10.200.0.1) sends to it. Needs root, /dev/net/tun, iproute2, iptables, dnsmasq.
# Usage: scripts/run_netns_tap.sh [timeout_s]
set -u
cd "$(dirname "$0")/.."
TMO=${1:-60}
NS=esp0
HV=veth-$NS-h; NV=veth-$NS-n
. /opt/esp/env.sh || exit 1
QEMU=$(command -v qemu-system-xtensa)
[ -f build-netns/qemu_smoke.bin ] || idf.py -B build-netns -D SDKCONFIG=build-netns/sdkconfig \
    -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.netns" build >/dev/null || exit 1
(cd build-netns && esptool --chip esp32 merge-bin --pad-to-size 4MB -o flash.bin @flash_args >/dev/null 2>&1) || exit 1

cleanup() {
  [ -n "${LPID:-}" ] && kill "$LPID" 2>/dev/null
  [ -f /run/dnsmasq-$NS.pid ] && kill "$(cat /run/dnsmasq-$NS.pid)" 2>/dev/null
  ip link del "$HV" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
}
trap cleanup EXIT
cleanup

ip netns add "$NS"
ip link add "$HV" type veth peer name "$NV"
ip link set "$NV" netns "$NS"
ip addr add 10.200.0.1/30 dev "$HV"; ip link set "$HV" up
ip -n "$NS" link set lo up
ip -n "$NS" addr add 10.200.0.2/30 dev "$NV"; ip -n "$NS" link set "$NV" up
ip -n "$NS" route add default via 10.200.0.1
ip -n "$NS" tuntap add tap0 mode tap
ip -n "$NS" addr add 192.168.100.1/24 dev tap0; ip -n "$NS" link set tap0 up
ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS" iptables -t nat -A POSTROUTING -s 192.168.100.0/24 -o "$NV" -j MASQUERADE
ip netns exec "$NS" dnsmasq --interface=tap0 --bind-interfaces --except-interface=lo \
   --dhcp-range=192.168.100.50,192.168.100.99,12h --dhcp-option=option:router,192.168.100.1 \
   --port=0 --no-ping --pid-file=/run/dnsmasq-$NS.pid --dhcp-leasefile=/run/dnsmasq-$NS.leases --log-dhcp \
   --log-facility="$PWD/build-netns/dnsmasq.log"

python3 scripts/udp_echo.py 10.200.0.1 3333 "$TMO" > build-netns/host_udp.log 2>&1 &
LPID=$!
sleep 0.5
T0=$(date +%s.%N)
timeout "$TMO" ip netns exec "$NS" "$QEMU" -nographic -machine esp32 \
  -drive file=build-netns/flash.bin,if=mtd,format=raw \
  -nic tap,ifname=tap0,script=no,downscript=no,model=open_eth -serial mon:stdio </dev/null 2>&1 | \
  while IFS= read -r line; do
    printf '%s\n' "$line"
    case "$line" in
      *SMOKE_GOT_IP*) echo "[host] boot->IP wall time: $(echo "$(date +%s.%N) - $T0" | bc) s";;
      *SMOKE_UDP_ECHO_OK*|*SMOKE_UDP_ECHO_FAIL*) pkill -f "qemu-system-xtensa.*build-netns/flash.bin"; break;;
    esac
  done > build-netns/qemu.log
echo "--- device log (filtered) ---"; grep -E 'SMOKE|boot->IP|esp_netif_handlers' build-netns/qemu.log
echo "--- dnsmasq ---"; grep -E 'DHCPACK' build-netns/dnsmasq.log
echo "--- NAT conntrack/iptables counters ---"; ip netns exec "$NS" iptables -t nat -L POSTROUTING -nv | tail -n +3
echo "--- host listener (root ns) ---"; cat build-netns/host_udp.log
grep -q SMOKE_UDP_ECHO_OK build-netns/qemu.log && grep -q 'RECV 10.200.0.2' build-netns/host_udp.log \
  && echo "RESULT: PASS (packet arrived from NAT address 10.200.0.2)" || { echo "RESULT: FAIL"; exit 1; }
