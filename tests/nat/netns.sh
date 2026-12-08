#!/bin/bash
# NAT testbed built from network namespaces.
#   netns.sh up                 create wan (bridge, 10.0.0.0/24) + pub (10.0.0.2, runs the DHT)
#   netns.sh peer <n> <type>    create router r<n> (10.0.0.<10+n>, NAT) and host h<n> (192.168.<n>.2)
#                               type: consistent | random | open (no NAT, host gets 10.0.0.<100+n>)
#   netns.sh esp <n> <type>     router r<n> with a TAP LAN for QEMU (ESP32 gets 192.168.<n>.2)
#   netns.sh home <n> <type> <taps> <hosts>
#                               a home LAN: router r<n> with a bridge (192.168.<n>.1/24) holding
#                               <taps> TAPs for QEMU (tap0..; DHCP from 192.168.<n>.10) and <hosts>
#                               Linux hosts h<n>x<j> (192.168.<n>.<100+j>)
#   netns.sh cut <n> / restore <n>   drop / restore router r<n>'s Internet uplink
#   netns.sh down               remove everything
# Run commands inside with: ip netns exec h<n> <cmd>
set -e
cmd=$1

veth_to_wan() { # <ns> <ifname-in-ns> <ip/cidr>
  local ns=$1 ifn=$2 addr=$3 peer="w-$1"
  ip link add "$peer" type veth peer name "$ifn" netns "$ns"
  ip link set "$peer" netns wan
  ip -n wan link set "$peer" master br0 up
  ip -n "$ns" addr add "$addr" dev "$ifn"
  ip -n "$ns" link set "$ifn" up
  ip -n "$ns" link set lo up
}

case "$cmd" in
  up)
    ip netns add wan
    ip -n wan link add br0 type bridge
    ip -n wan link set br0 up
    ip -n wan link set lo up
    ip netns add pub
    veth_to_wan pub eth0 10.0.0.2/24
    ;;
  peer)
    n=$2 type=${3:-consistent}
    if [ "$type" = open ]; then
      ip netns add "h$n"
      veth_to_wan "h$n" eth0 "10.0.0.$((100 + n))/24"
      exit 0
    fi
    ip netns add "r$n"
    ip netns add "h$n"
    veth_to_wan "r$n" eth0 "10.0.0.$((10 + n))/24"
    ip link add lan0 netns "r$n" type veth peer name eth0 netns "h$n"
    ip -n "r$n" addr add "192.168.$n.1/24" dev lan0
    ip -n "r$n" link set lan0 up
    ip -n "h$n" addr add "192.168.$n.2/24" dev eth0
    ip -n "h$n" link set eth0 up
    ip -n "h$n" link set lo up
    ip -n "h$n" route add default via "192.168.$n.1"
    ip netns exec "r$n" sysctl -qw net.ipv4.ip_forward=1
    if [ "$type" = random ]; then
      ip netns exec "r$n" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE --random-fully
    else
      ip netns exec "r$n" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
    fi
    # a NAT drops unsolicited inbound traffic
    ip netns exec "r$n" iptables -A FORWARD -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "r$n" iptables -A FORWARD -i eth0 -j DROP
    # Unsolicited packets addressed to the router itself must be dropped before conntrack
    # confirms an entry for them: otherwise a later outbound packet with the same tuple
    # (a simultaneous holepunch) gets a different source port, which no real NAT does.
    ip netns exec "r$n" iptables -A INPUT -i eth0 -m conntrack --ctstate NEW -j DROP
    ;;
  esp)
    # Router r<n> whose LAN side is a TAP for an emulated ESP32 (QEMU must run inside r<n>).
    # dnsmasq leases 192.168.<n>.2 to it.
    n=$2 type=${3:-consistent}
    ip netns add "r$n"
    veth_to_wan "r$n" eth0 "10.0.0.$((10 + n))/24"
    ip -n "r$n" tuntap add tap0 mode tap
    ip -n "r$n" addr add "192.168.$n.1/24" dev tap0
    ip -n "r$n" link set tap0 up
    ip netns exec "r$n" sysctl -qw net.ipv4.ip_forward=1
    if [ "$type" = random ]; then
      ip netns exec "r$n" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE --random-fully
    else
      ip netns exec "r$n" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
    fi
    ip netns exec "r$n" iptables -A FORWARD -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "r$n" iptables -A FORWARD -i eth0 -j DROP
    ip netns exec "r$n" iptables -A INPUT -i eth0 -m conntrack --ctstate NEW -j DROP
    ip netns exec "r$n" dnsmasq --interface=tap0 --bind-interfaces --except-interface=lo \
      --dhcp-range="192.168.$n.2,192.168.$n.2,12h" --dhcp-option=option:router,"192.168.$n.1" \
      --port=0 --no-ping --pid-file="/run/dnsmasq-r$n.pid" --dhcp-leasefile="/run/dnsmasq-r$n.leases"
    ;;
  home)
    n=$2 type=${3:-consistent} taps=${4:-0} hosts=${5:-0}
    ip netns add "r$n"
    veth_to_wan "r$n" eth0 "10.0.0.$((10 + n))/24"
    ip -n "r$n" link add br0 type bridge
    ip -n "r$n" addr add "192.168.$n.1/24" dev br0
    ip -n "r$n" link set br0 up
    for k in $(seq 0 $((taps - 1))); do
      ip -n "r$n" tuntap add "tap$k" mode tap
      ip -n "r$n" link set "tap$k" master br0 up
    done
    for j in $(seq 1 "$hosts"); do
      h="h${n}x$j"
      ip netns add "$h"
      ip link add "l$j" netns "r$n" type veth peer name eth0 netns "$h"
      ip -n "r$n" link set "l$j" master br0 up
      ip -n "$h" addr add "192.168.$n.$((100 + j))/24" dev eth0
      ip -n "$h" link set eth0 up
      ip -n "$h" link set lo up
      ip -n "$h" route add default via "192.168.$n.1"
    done
    ip netns exec "r$n" sysctl -qw net.ipv4.ip_forward=1
    if [ "$type" = random ]; then
      ip netns exec "r$n" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE --random-fully
    else
      ip netns exec "r$n" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
    fi
    ip netns exec "r$n" iptables -A FORWARD -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "r$n" iptables -A FORWARD -i eth0 -j DROP
    ip netns exec "r$n" iptables -A INPUT -i eth0 -m conntrack --ctstate NEW -j DROP
    if [ "$taps" -gt 0 ]; then
      ip netns exec "r$n" dnsmasq --interface=br0 --bind-interfaces --except-interface=lo \
        --dhcp-range="192.168.$n.10,192.168.$n.60,12h" --dhcp-option=option:router,"192.168.$n.1" \
        --port=0 --no-ping --pid-file="/run/dnsmasq-r$n.pid" --dhcp-leasefile="/run/dnsmasq-r$n.leases"
    fi
    ;;
  cut)
    ip netns exec "r$2" iptables -I FORWARD 1 -o eth0 -j DROP
    ip netns exec "r$2" iptables -I FORWARD 1 -i eth0 -j DROP
    ;;
  restore)
    ip netns exec "r$2" iptables -D FORWARD -o eth0 -j DROP
    ip netns exec "r$2" iptables -D FORWARD -i eth0 -j DROP
    ;;
  down)
    for ns in $(ip netns list | awk '{print $1}'); do
      case "$ns" in wan|pub|r[0-9]*|h[0-9]*) [ -f "/run/dnsmasq-$ns.pid" ] && kill "$(cat "/run/dnsmasq-$ns.pid")" 2>/dev/null; rm -f "/run/dnsmasq-$ns.pid" "/run/dnsmasq-$ns.leases"; ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del "$ns";; esac
    done
    ;;
  *) echo "usage: $0 up|peer <n> <type>|esp <n> <type>|home <n> <type> <taps> <hosts>|cut <n>|restore <n>|down"; exit 2;;
esac
