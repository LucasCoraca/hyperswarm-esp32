# hyperswarm-esp32

A C implementation of HyperDHT and Hyperswarm topics. It is wire-compatible with the Node.js
reference (`hyperdht` 6.x / `hyperswarm` 4.x) and packaged as an ESP-IDF component. The same
code also builds on Linux, which is how most of it is tested.

What it does:

- **dht-rpc** client: bootstrap, iterative queries, routing table, tokens.
- **HyperDHT client**: `FIND_PEER`, then a Noise IK handshake through a relay, then UDP
  holepunching (consistent and random NATs, including birthday sockets), then an encrypted
  stream.
- **HyperDHT server**: signed `ANNOUNCE` to the 3 closest relays, relay pings and refresh,
  handshakes and holepunching from the server side.
- **Transport**: a UDX subset with reliable ordered streams, SACK, congestion control, receive
  window and backpressure, and unordered datagrams. It also accepts the larger packets the peer
  sends when it probes the MTU. On top of it,
  secret-stream (XChaCha20-Poly1305 secretstream framing).
- **Hyperswarm topics** (`hs_swarm`): join a topic as server and/or client, periodic
  `LOOKUP` and `ANNOUNCE`, one connection per peer with Hyperswarm's duplicate rule, and
  reconnect with backoff.

The protocol notes this was built from are in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Layout

```
components/hyperdht/      ESP-IDF component (also built on Linux by the top-level CMakeLists)
  include/hs_hyperdht.h     connect / server / connection API
  include/hs_swarm.h        topics
  Kconfig                   memory knobs (DHT table size, birthday sockets, frame and window sizes)
tools/hs_cli.c            test CLI: connect / listen / swarm (same code runs on the ESP32)
esp32/hs-node/            ESP-IDF firmware that runs hs_cli commands received over UART
esp32/*.sh                QEMU runners: one node, N pairs behind NATs, mixed mesh
tests/                    unit + interop tests against Node, NAT testbed (netns + iptables)
```

## Using it on an ESP32

Add `components/hyperdht` and the [libsodium component](https://github.com/espressif/idf-extra-components/tree/master/libsodium)
to `EXTRA_COMPONENT_DIRS`. Then run a loop in a task with a 16–24 KB stack:

```c
#include "hs_swarm.h"

static void on_open(hs_conn_t *c) { hs_conn_write(c, (const uint8_t *) "hi\n", 3); }
static void on_data(hs_conn_t *c, const uint8_t *d, size_t n) { /* ... */ }

void swarm_task(void *arg) {
  static hs_loop_t loop; static hs_hyperdht_t hd; static hs_swarm_t sw;
  hs_loop_init(&loop);
  hs_crypto_init();
  hs_hyperdht_opts_t opts = {0};            // NULL bootstrap = the public HyperDHT bootstrap nodes
  hs_hyperdht_init(&hd, &loop, &opts);
  uint8_t topic[32];
  hs_hash(topic, (const uint8_t *) "my-topic", 8);
  hs_conn_callbacks_t ccb = {.on_open = on_open, .on_data = on_data};
  hs_swarm_init(&sw, &hd, NULL, NULL, &ccb, NULL);
  hs_swarm_join(&sw, topic, true, true);    // announce + look up
  hs_loop_run(&loop, 0);
}
```

On the Node side, the matching peer is `swarm.join(crypto.hash(Buffer.from('my-topic')))`
(BLAKE2b-256, the same `hs_hash`). For a plain HyperDHT connection by public key, use
`hs_connect()` / `hs_server_listen()` from `hs_hyperdht.h`.

Flow control: `hs_conn_write` returns 1 (keep writing), 0 (wait for `on_drain`) or -1 (error).
`hs_conn_pause` / `hs_conn_resume` close and reopen the receive window.

### Resources (ESP32, default Kconfig)

- Flash: about 470 KB for the test firmware, including lwIP and libsodium.
- Heap: about 265 KB free after Wi-Fi/Ethernet bring-up. The lowest free heap seen was 62–116 KB
  in the 8-peer mesh tests, and 35 KB when echoing 64 KB frames.
- Sockets: birthday holepunching against random NATs needs many UDP sockets. lwIP caps
  `LWIP_MAX_SOCKETS` at about 58, so the firmware uses 44 birthday sockets. Linux uses 256.

## Building and testing on Linux

```
cmake -B build && cmake --build build -j
```

The interop tests need Node and the reference modules in `ref/node_modules`
(`mkdir ref && cd ref && npm i hyperdht hyperswarm udx-native b4a`):

| Test | What it checks |
| --- | --- |
| `tests/test_noise_ss` + `interop_noise.js` | Noise IK and secretstream against the JS implementation |
| `tests/test_udx` + `interop_udx.js` | UDX streams against libudx |
| `build/hs_cli connect/listen` + `tests/node/testnet.js` | client and server echo against Node, up to 20 MB |
| `tests/nat/matrix.sh` (root, netns) | every NAT-type pair (open / consistent / random) for C↔C, C↔Node, Node↔C, Node↔Node |
| `esp32/scale.sh <pairs>` | emulated ESP32 server/client pairs, each behind its own NAT |
| `esp32/mesh.sh <n> <secs>` | n emulated ESP32s plus C and Node peers on one topic |

The ESP32 runs use `qemu-system-xtensa` (Espressif's fork) with the `open_eth` NIC on a TAP
inside a NAT network namespace. Each instance uses about 180 MB RAM.

## Results

- **NAT matrix**: 20/20 supported pairs pass, across all four C/Node combinations. The 4
  random↔random pairs fail with `HOLEPUNCH_ABORTED`, as they do in the reference: HyperDHT
  does not support that combination.
- **ESP32 scale**: with 6 pairs (12 QEMU instances), 6/6 connected and echoed. With 12 pairs
  (24 instances), 10/12. Every consistent-NAT pair passed; random-NAT pairs passed 4 times
  out of 6, the expected birthday-punch odds with 44 sockets.
- **Mixed mesh** (`mesh.sh 4 200`): 4 ESP32s, 2 C peers and 2 Node Hyperswarm peers, each behind
  its own NAT, 3 of the 8 behind random NATs. Every peer reached every peer it can reach:
  50/50 greetings. Random-NAT peers take a few minutes to fill in, because HyperDHT allows one
  random punch per node every 20 s. The swarm retries "try later" answers on that time scale.

## Limitations and next steps

- Not yet run on real ESP32 hardware or against the public DHT. Every test above used a
  local Node testnet. The code paths are the same, but Wi-Fi latency and real NATs are
  untested.
- IPv4 only, as HyperDHT is today.
- The client does not use the relay addresses from lookup records to skip `FIND_PEER`.
  Leaving a topic does not unannounce: records expire on their own.
- UDX covers what HyperDHT connections use: one stream per connection, SACK, a receive window and
  datagrams. It is tuned for small memory rather than throughput.
- Memory is static-capped (`HS_SWARM_MAX_PEERS` 16, `HS_SERVER_MAX_SLOTS` 8, 4 topics) and tunable in Kconfig.
