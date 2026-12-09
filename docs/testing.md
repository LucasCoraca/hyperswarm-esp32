# Testing

The tests check the port at three levels:

1. **Interop:** byte for byte against the reference JavaScript modules.
2. **Networks:** in emulated NAT networks built from Linux network namespaces.
3. **Firmware:** the real ESP32 firmware, running in QEMU on those networks.

None of them uses the public DHT: each test starts its own Node HyperDHT testnet.

## Requirements

| For | You need |
| --- | --- |
| Unit and interop tests | CMake, a C compiler, libsodium (`libsodium-dev`), Node.js ≥ 18 |
| Reference modules | `mkdir ref && cd ref && npm i hyperdht hyperswarm udx-native b4a` |
| NAT testbed | root, `iproute2`, `iptables`, `dnsmasq` (for `home`) |
| ESP32 runs | ESP-IDF 5.5 and Espressif's `qemu-system-xtensa`; see [esp32/README-toolchain.md](../esp32/README-toolchain.md) |

Build the Linux binaries first: `cmake -B build && cmake --build build -j`.
That gives `build/hs_cli`, `build/test_noise_ss`, `build/test_udx` and `build/smart_switch`.

## Interop tests

| Command | Checks |
| --- | --- |
| `node tests/interop_noise.js` | Noise IK handshake and secret-stream, with C as initiator and as responder against `noise-handshake` and `@hyperswarm/secret-stream` |
| `node tests/interop_udx.js [bytes] [drop]` | bulk transfer both ways between C UDX and `udx-native`, `drop` is the percentage of packets the C side drops, sent and received |

Echo against Node over a local testnet:

```bash
node tests/node/testnet.js &            # prints {"bootstrap":...} and {"server":"<key>"}
build/hs_cli connect <bootstrap> <key> 1000000
# RESULT OK connect_ms=... transfer_ms=... bytes=1000000 retransmits=...
```

Options for `testnet.js` (env):

- `FIREWALLED=1`: the Node server stays firewalled, so the connection takes the holepunch path.
- `CLIENT_TO=<key>`: Node connects as a client to a C server started with
  `build/hs_cli listen <bootstrap> <seed>`.

## The command-line peer

`hs_cli` drives every network test. It prints one line per event, which the scripts grep.

```
hs_cli connect <bootstrap> <pubkey> [bytes]     # connect, echo bytes, print RESULT
hs_cli listen  <bootstrap> <seed>               # echo server, key from hash(seed)
hs_cli swarm   <bootstrap> <topic> <seconds> [seed [refresh_ms [opts]]]
```

- `<bootstrap>` is `host:port[,host:port...]`, or `public` for the public DHT.
- `opts` (or the `HS_SWARM_OPTS` environment variable) is a comma-separated list:
  - `nolan` disables LAN discovery.
  - `allow=<seed>+<seed>` sets an allowlist of peers by their seed words (the keys come from
    `hash(seed)`, as in the tests).
- `HS_TIMEOUT` sets the connect timeout, in milliseconds.

| Line | Meaning |
| --- | --- |
| `BOOTSTRAPPED nodes=N after Tms` | the DHT is ready |
| `LISTENING <key>` | server announced |
| `OPEN after Tms (remote ...)` / `RESULT OK|FAIL ...` | connect mode |
| `SERVER_CONNECTION` / `SERVER_CONNECTION_CLOSED` | listen mode |
| `SWARM_KEY <key>` | swarm mode, own public key |
| `SWARM_OPEN <key> via=ip:port initiator=0|1 t=s` | connection open, and the address it runs over |
| `SWARM_DATA` / `SWARM_CLOSE` / `SWARM_FAIL ... attempt=n` | swarm events |
| `SWARM_STATUS t= open= lan_rx= lan_connects= dht_nodes= <key8>:<age>...` | every 5 s; age is seconds since that peer's last data (−1 = none) |
| `SWARM_SUMMARY ...` | at exit: counters |

Swarm peers greet each other once per connection and then send `tick` every few seconds, so
`SWARM_STATUS` ages show which connections are really alive.

`esp32/hs-node` is the same program as firmware. It reads its command line from the serial
port, and `run_node.sh` sends it.

## NAT testbed

`tests/nat/netns.sh` builds an emulated Internet out of network namespaces:

```
 wan bridge 10.0.0.0/24 ── pub 10.0.0.2 (Node testnet / DHT bootstrap)
      ├── r1 10.0.0.11 (NAT) ── h1 192.168.1.2
      ├── r2 10.0.0.12 (NAT) ── h2 192.168.2.2
      └── ...
```

| Command | Creates |
| --- | --- |
| `netns.sh up` | the `wan` bridge and `pub` |
| `netns.sh peer <n> <type>` | router `r<n>` and host `h<n>` |
| `netns.sh esp <n> <type>` | router `r<n>` with a TAP for one QEMU ESP32 (192.168.n.2) |
| `netns.sh home <n> <type> <taps> <hosts>` | a home LAN: bridge 192.168.n.1/24, `<taps>` TAPs with DHCP, hosts `h<n>x<j>` at .100+j |
| `netns.sh cut <n>` / `restore <n>` | drop / restore `r<n>`'s Internet uplink |
| `netns.sh down` | remove everything |

NAT types:

- `consistent`: iptables MASQUERADE, so the same public port for every destination.
- `random`: `--random-fully`, so a new public port for every destination.
- `open`: no NAT.

Helpers:

- `tests/nat/dht.sh [log]`: (re)starts the Node testnet in `pub` and prints the bootstrap address.
- `tests/nat/case.sh <bootstrap> <c|node> <client-ns> <c|node> <server-ns> [bytes]`: one
  connection, printing `CASE ... OK|FAIL`.
- `tests/nat/matrix.sh [rounds]`: every NAT pairing × {C, Node} client × {C, Node} server.

## ESP32 in QEMU

Build the firmware once, then merge it into a flash image:

```bash
. /opt/esp/env.sh
cd esp32/hs-node && idf.py build
cd build && esptool --chip esp32 merge-bin --pad-to-size 4MB -o flash.bin @flash_args
```

Each QEMU instance uses the `open_eth` NIC on a TAP in a router namespace and takes about
180 MB of RAM. `esp32/run_node.sh <n> "<command>" <log> [timeout]` boots one inside `r<n>`
(`TAP=tapK` picks the TAP) and sends it the command once it has an IP address.

| Script | Scenario |
| --- | --- |
| `esp32/scale.sh <pairs> [bytes]` | N ESP32 servers and N ESP32 clients, each behind its own NAT, all connecting at once; NAT types alternate |
| `esp32/mesh.sh <n> [secs]` | n ESP32s, 2 C peers, 2 Node Hyperswarm peers on one topic; counts greetings between all pairs |
| `esp32/home.sh` | a home LAN (3 ESP32s, a C host, a Node host) and two remote peers; the uplink is cut at t=60 and restored at t=150; an ESP32 boots and a host restarts during the outage |

`home.sh` prints, for each snapshot (online, outage, restored), which peers each one has a live
connection to. It then prints how long recovery took and `HOME live=<ok>/<expected>`.

`esp32/qemu-smoke` is the minimal UDP smoke test used to bring up the emulator
(`scripts/run_smoke.sh`).

## Results

Last runs, on a 4-CPU container:

| Test | Result |
| --- | --- |
| Interop (Noise, secret-stream, UDX) | Noise and secret-stream interoperate with the JS modules both ways; UDX 300 KB both ways at 0% and 10% loss, see the note below for 25% |
| Echo C↔Node | up to 20 MB both ways |
| `matrix.sh` | 20/20 supported pairs; the 4 random↔random cases fail as in the reference |
| `scale.sh 6` / `12` | 6/6 and 10/12 pairs; the misses were random-NAT birthday punches |
| `mesh.sh 4 200` | 50, 36, 46 of 50 greetings; every miss involved a random-NAT peer |
| `home.sh` | 94/94 live connections; home peers connected over the LAN, offline boot connected in ≤ 10 s, remote peers back 5–30 s after the uplink returned |
| Smart switch (Linux + QEMU) | remote control over the "Internet", LAN control during an outage, unknown keys refused |
| AddressSanitizer build (`-DSANITIZE=ON`) | no leaks or errors in a swarm run that shuts down with connections open |

**Known issue: closing under heavy loss.** With `interop_udx.js 300000 25` (25% of
packets dropped), every byte arrives intact both ways, but about half the runs end with the Node
side reporting `connection timed out`. The C stream closes as soon as both ENDs are
acknowledged; if its last ACK is lost, the other side keeps resending its END to a stream that
no longer exists. That is TCP's "last ACK" problem without a TIME_WAIT. Data is not affected,
only how the remote end reports the close. At 10% loss it didn't happen in the runs so far.

Not yet tested: real ESP32 hardware over Wi-Fi, the public DHT, and IPv6 (unsupported by
HyperDHT).

## Writing a new scenario

Copy `home.sh` or `mesh.sh`:

1. Build the namespaces with `netns.sh`.
2. Start the DHT with `dht.sh`.
3. Start peers with `ip netns exec <ns> build/hs_cli swarm ...`, `node tests/node/swarm.js`
   or `run_node.sh`.
4. Grep their `SWARM_*` lines.

Always run `netns.sh down` and `pkill -f qemu-system-xtensa` before starting. If a container
restart leaves stale entries in `/run/netns`, delete them by hand.
