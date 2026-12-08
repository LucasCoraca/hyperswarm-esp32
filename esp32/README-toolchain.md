# ESP32 toolchain + QEMU emulation (Linux container)

Verified on 2026-12-08: Ubuntu 24.04 container, root, 4 CPUs. Everything lives under `/opt/esp`.

| Item | Version / path |
|---|---|
| ESP-IDF | v5.5.6, `/opt/esp/esp-idf` (shallow clone with submodules, 698 MB) |
| Tools (`IDF_TOOLS_PATH`) | `/opt/esp/tools` (about 4 GB; `dist/` holds 521 MB of tarballs you can delete) |
| Xtensa GCC | `xtensa-esp-elf` esp-14.2.0_20260121 (esp32 and esp32s3) |
| QEMU | `qemu-system-xtensa` 9.2.2 (esp_develop_9.2.2_20260417) |
| Python venv | `/opt/esp/tools/python_env/idf5.5_py3.13_env` |

## Install steps that worked

dl.espressif.com and components.espressif.com are blocked by the proxy (403). All tool tarballs
listed in ESP-IDF v5.5.6's `tools/tools.json` come from github.com release assets, which are
reachable. The only failure was the pip constraints file, which comes from dl.espressif.com.

```bash
apt-get install -y git wget flex bison gperf python3 python3-pip python3-venv cmake ninja-build ccache \
  libffi-dev libssl-dev dfu-util libusb-1.0-0 libsdl2-2.0-0 libslirp0 libgcrypt20 libglib2.0-0 \
  libpixman-1-0 iptables dnsmasq-base iproute2 bc
mkdir -p /opt/esp && cd /opt/esp
git clone -b v5.5.6 --recursive --shallow-submodules --depth 1 -j 8 https://github.com/espressif/esp-idf
cd esp-idf
export IDF_TOOLS_PATH=/opt/esp/tools
./install.sh esp32,esp32s3      # installs all toolchains from GitHub, then FAILS at the python step:
#   WARNING: Download failure: <urlopen error Tunnel connection failed: 403 Forbidden
#     (agent proxy: no rule or network setting allows this host)>  (dl.espressif.com/dl/esp-idf/espidf.constraints.v5.5.txt)
python3 tools/idf_tools.py install-python-env --no-constraints   # works: packages come from PyPI
python3 tools/idf_tools.py install qemu-xtensa                   # from github.com/espressif/qemu releases
```

Side effect of `--no-constraints`: pip installs the newest versions allowed by ESP-IDF's requirements
instead of Espressif's pinned versions. Everything tested here works. `export.sh` would fail with
`ERROR: /opt/esp/tools/espidf.constraints.v5.5.txt doesn't exist`, so `env.sh` sets
`IDF_PYTHON_CHECK_CONSTRAINTS=no`.

## Environment

```bash
. /opt/esp/env.sh        # quiet wrapper around $IDF_PATH/export.sh; returns 1 if idf.py is not on PATH afterwards
idf.py --version         # ESP-IDF v5.5.6
qemu-system-xtensa --version
```

An esp32s3 build was also tested (the `hello_world` example built without errors).

## Smoke test: `esp32/qemu-smoke`

The app (`main/main.c`) does the following:
1. Calls `example_connect()` from `$IDF_PATH/examples/common_components/protocol_examples_common`,
   which is added through `EXTRA_COMPONENT_DIRS`. It uses `CONFIG_EXAMPLE_CONNECT_ETHERNET=y`,
   `CONFIG_EXAMPLE_USE_OPENETH=y` and `CONFIG_ETH_USE_OPENETH=y` (see `sdkconfig.defaults`).
2. Gets an IPv4 address by DHCP.
3. Sends 3 UDP datagrams to `CONFIG_SMOKE_TARGET_HOST:CONFIG_SMOKE_TARGET_PORT`
   (default `10.0.2.2:3333`, the slirp host alias; an empty value means the DHCP gateway) and waits up to 2 s for each echo.
4. Logs the result lines `SMOKE_GOT_IP`, `SMOKE_REPLY`, and then `SMOKE_UDP_ECHO_OK n/3` or `SMOKE_UDP_ECHO_FAIL`, and stays idle.

`scripts/udp_echo.py [bind] [port] [timeout_s]` is the UDP echo server that runs on the host.

### Build and run (slirp user-mode networking)

```bash
cd esp32/qemu-smoke
. /opt/esp/env.sh
idf.py build
scripts/run_smoke.sh 60      # merge-bin + udp_echo.py + QEMU under `timeout`; prints RESULT: PASS/FAIL
```

The script does the following:
```bash
cd build && esptool --chip esp32 merge-bin --pad-to-size 4MB -o flash.bin @flash_args
qemu-system-xtensa -nographic -machine esp32 -drive file=build/flash.bin,if=mtd,format=raw \
  -nic user,model=open_eth -serial mon:stdio
```
Output from a successful run:
```
I (3676) esp_netif_handlers: example_netif_eth ip: 10.0.2.15, mask: 255.255.255.0, gw: 10.0.2.2
I (3686) smoke: SMOKE_REPLY from 10.0.2.2:3333 rtt_ms=4: echo: hello from esp32 10.0.2.15 #0
I (4286) smoke: SMOKE_UDP_ECHO_OK 3/3 to 10.0.2.2:3333
host: RECV 127.0.0.1:53603 b'hello from esp32 10.0.2.15 #0'
```
(With slirp, the host sees the packets coming from 127.0.0.1.) `idf.py qemu --qemu-extra-args "-nic user,model=open_eth"`
also works. Wrap it in `timeout`, because it runs in the foreground until it is killed.

Harmless log noise: `esp_eth_ioctl(533): add mac address to filter not supported` and
`Failed to add multicast filter for IPv6` (the openeth MAC has no hardware filter).

## Running QEMU on a TAP device inside a network namespace (NAT per device)

This works. `scripts/run_netns_tap.sh 60` builds the variant in `build-netns/`
(`sdkconfig.netns` sets `CONFIG_SMOKE_TARGET_HOST="10.200.0.1"`) and creates this setup:

```
root ns: veth-esp0-h 10.200.0.1/30  <-->  netns esp0: veth-esp0-n 10.200.0.2/30 (default via 10.200.0.1)
                                          tap0 192.168.100.1/24, dnsmasq DHCP .50-.99 (--no-ping)
                                          ip_forward=1; iptables -t nat POSTROUTING -s 192.168.100.0/24 -o veth-esp0-n -j MASQUERADE
                                          QEMU run with `ip netns exec esp0`:  -nic tap,ifname=tap0,script=no,downscript=no,model=open_eth
```
Result: the device got `192.168.100.58` from dnsmasq. The listener in the root namespace (bound to 10.200.0.1:3333)
received `RECV 10.200.0.2:59118 b'hello from esp32 192.168.100.58 #0'`, so the packets were NATed to the netns
address, and the device got all 3 replies. The MASQUERADE counter showed 1 packet (one conntrack flow).
The script removes the netns, veth and dnsmasq on exit.

Notes for running many instances:
- Create the TAP inside the netns first (`ip -n NS tuntap add tap0 mode tap`), then start QEMU with
  `ip netns exec NS`. Each netns can reuse the name `tap0` and the same private subnet.
- Every QEMU instance has the default MAC `52:54:00:12:34:56`. This is fine when each instance has its own netns,
  but pass `-nic tap,...,mac=52:54:00:xx:xx:xx` if instances share an L2 segment.
- iptables here is `iptables v1.8.10 (nf_tables)` and works per netns.
- Without `--no-ping`, dnsmasq checks each address with a ping before offering it, which adds about 3 s to DHCP (boot to IP was 5.3 s instead of 2.4 s).
- A static IP is also possible, but `example_connect()` always uses DHCP, so a static IP needs custom
  `esp_netif` code (`esp_netif_dhcpc_stop` + `esp_netif_set_ip_info`).

## Measurements (one instance, 4-vCPU container)

| Metric | Value |
|---|---|
| Boot to IP, slirp (wall time from QEMU start) | about 2.5 s (device log: IP at 3.68 s of emulated time; app reached IP 1.5 s after `app_main` started) |
| Boot to IP, TAP + dnsmasq `--no-ping` | about 2.4 s (5.3 s without `--no-ping`) |
| UDP RTT | 0 to 5 ms |
| Idle RSS | about 178 MB (VmRSS 177936 kB; `-accel tcg,tb-size=16` did not reduce it: 183 MB) |
| Idle CPU | about 2.7 % of one core (measured over 30 s after boot, device idle in `vTaskDelay`) |
| Threads | 4 |
| Flash image | 4 MB merged `flash.bin`; app 0x53290 bytes |

Estimate: 4 vCPUs / 15 GB RAM should run several dozen idle instances, with RAM (about 180 MB each) as the limit.
Boot is CPU-heavy, so stagger the starts.
