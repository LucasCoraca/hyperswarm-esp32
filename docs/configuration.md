# Configuration

Memory and socket use are set at compile time. On ESP-IDF most options are in
`idf.py menuconfig` → **HyperDHT**; the rest are plain C defines.

- [Kconfig options](#kconfig-options)
- [Other compile-time options](#other-compile-time-options)
- [Sockets](#sockets)
- [Memory](#memory)
- [Recommended sdkconfig](#recommended-sdkconfig)

## Kconfig options

The Linux build uses the header defaults (right-hand column) unless you pass `-D` flags.

| Option | ESP32 default | Linux default | What it does |
| --- | --- | --- | --- |
| `HS_DHT_MAX_NODES` | 32 | 64 | Routing table size. 48 bytes per node. |
| `HS_BIRTHDAY_SOCKETS` | 8 | 256 | Extra sockets opened to punch out of a random NAT towards a consistent one. The odds of a punch grow linearly with this (the Node reference uses 256). Only used when *our* NAT randomises ports. The test firmware uses 44. |
| `HS_SS_MAX_FRAME` | 65600 | 16 MiB − 1 | Largest encrypted frame accepted. A frame is buffered whole before it's delivered. **A Node peer sends each `write()` as one frame**, so keep Node-side writes below this, or the ESP32 drops the connection. |
| `HS_MAX_SEND_FRAME` | 4096 | 16384 | Our writes are split into frames of at most this size (and encrypted through a buffer of this size). |
| `HS_UDX_MAX_QUEUED` | 8192 | 48 KiB | Send queue high-water mark: above it `hs_conn_write` returns 0 and `on_drain` follows. |
| `HS_UDX_MAX_QUEUED_HARD` | 16384 | 4 × the above | A write that would exceed this is refused (`-1`) without queuing anything. |
| `HS_UDX_WINDOW` | 16 | 32 | Packets in flight and out-of-order packets buffered per connection (power of 2). The advertised receive window is this × 1152 bytes. Higher is faster on long links and costs up to 2.3 KB of heap per packet per connection. |
| `HS_DEBUG_LOG` | off | off (`-DHS_DEBUG_LOG`) | `printf` debug output from the DHT, puncher, server and swarm. |

## Other compile-time options

These aren't in Kconfig. Several change the size of public structs, so **define them for the
whole build, not just one file**: on ESP-IDF, in the project's `CMakeLists.txt` between
`include(.../project.cmake)` and `project()`:

```cmake
idf_build_set_property(COMPILE_DEFINITIONS "HS_SWARM_MAX_PEERS=8" APPEND)
```

On Linux: `cmake -B build -DCMAKE_C_FLAGS="-DHS_SWARM_MAX_PEERS=8"`.

| Define | Default | |
| --- | --- | --- |
| `HS_SWARM_MAX_TOPICS` | 4 | Topics a swarm can join (also limited to 8 by the LAN bookkeeping). |
| `HS_SWARM_MAX_PEERS` | 16 | Connections per swarm (`sw->max_peers` can lower it at run time). |
| `HS_SWARM_LAN_PEERS` | 16 | Peers remembered from LAN beacons. |
| `HS_CONN_IDLE_TIMEOUT_MS` | 20000 | Close a connection that received nothing for this long. 0 disables it. |
| `HS_LOG(...)` | | Define it yourself to route debug output (to `ESP_LOGD`, for example). |

Fixed limits: 8 concurrent handshakes per server (`HS_SERVER_MAX_SLOTS`), 3 announce relays,
6 relays tried per connection attempt, LAN beacon interval 5 s on UDP port 49738.

## Sockets

lwIP has a fixed socket table, and its default of 10 is too small. What this library opens:

| Socket | How many |
| --- | --- |
| DHT socket (also carries direct and LAN connections) | 1 |
| LAN beacon socket (swarm with LAN discovery on) | 1 |
| Holepunched connection (keeps the socket it punched with) | 1 per connection |
| Connection attempt in progress | 1 per attempt |
| Birthday sockets, only while punching from a random NAT | `HS_BIRTHDAY_SOCKETS` |

So `CONFIG_LWIP_MAX_SOCKETS` ≥ 2 + connections + attempts + `HS_BIRTHDAY_SOCKETS` + whatever
your own code opens. Set `CONFIG_LWIP_MAX_UDP_PCBS` to the same value. `LWIP_MAX_SOCKETS` can't
exceed about 58, because the event loop uses `select()` (FD_SETSIZE is 64 and lwIP reserves
some descriptors).

Two configurations that were tested:

| | Sockets | Birthday | Connections to plan for |
| --- | --- | --- | --- |
| Smart switch example | 32 | 16 | ~12 |
| Test firmware (`esp32/hs-node`) | 56 | 44 | ~10, with better odds against random NATs |

## Memory

Measured on the emulated ESP32 over Ethernet. Wi-Fi takes more: the smart switch's Wi-Fi build
has 22 KB more static RAM than the Ethernet build, and Wi-Fi also allocates buffers at run time
(not measured here, since QEMU has no Wi-Fi).

| | |
| --- | --- |
| Free heap once the network is up | ~265 KB |
| Lowest free heap, 6–7 open connections (mesh and home tests) | 87–137 KB |
| Lowest free heap, one connection echoing 64 KB frames as fast as possible | ~35 KB |
| Task stack actually used (24 KB task) | ~8 KB |
| Flash: test firmware (Ethernet) / smart switch (Wi-Fi) | ~470 KB / ~930 KB |

Worst case per busy connection ≈ `HS_SS_MAX_FRAME` (one incoming frame) +
`HS_UDX_MAX_QUEUED_HARD` (send queue) + one write + 2 × `HS_UDX_WINDOW` × 1.2 KB (packets
in flight and out of order). With the defaults that's about 120 KB, but only while data flows
in both directions at full speed. An idle connection costs about 3.5 KB (`hs_conn_t` +
`hs_udx_stream_t`, measured on 64-bit Linux; slightly less on the 32-bit ESP32).

To fit more connections, lower `HS_SS_MAX_FRAME` (if your peers write small messages),
`HS_UDX_WINDOW` and the queue limits.

## Recommended sdkconfig

```
CONFIG_LWIP_MAX_SOCKETS=32
CONFIG_LWIP_MAX_UDP_PCBS=32
CONFIG_HS_BIRTHDAY_SOCKETS=16
# UDX sends bursts of datagrams; the default mailbox drops some
CONFIG_LWIP_UDP_RECVMBOX_SIZE=32
CONFIG_COMPILER_OPTIMIZATION_PERF=y
```

Not tested yet: on real hardware, Wi-Fi power saving delays incoming packets and may disturb
holepunch timing. If connections fail on Wi-Fi, try `esp_wifi_set_ps(WIFI_PS_NONE)`.
