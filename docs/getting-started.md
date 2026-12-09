# Getting started

1. [Build on Linux](#1-build-on-linux)
2. [Run two peers on one machine](#2-run-two-peers-on-one-machine)
3. [Talk to a Node.js peer](#3-talk-to-a-nodejs-peer)
4. [Use it in your own ESP-IDF project](#4-use-it-in-your-own-esp-idf-project)
5. [Write a program](#5-write-a-program)

## 1. Build on Linux

You need a C compiler, CMake ≥ 3.16, pkg-config and libsodium:

```sh
sudo apt-get install build-essential cmake pkg-config libsodium-dev   # Debian / Ubuntu
git clone https://github.com/LucasCoraca/hyperswarm-esp32
cd hyperswarm-esp32
cmake -B build && cmake --build build -j
```

This builds the library (`libhyperdht.a`), the test CLI `build/hs_cli`, the
[smart switch example](../examples/smart-switch/README.md) `build/smart_switch` and the unit
tests. Add `-DSANITIZE=ON` to the first command for an AddressSanitizer/UBSan build.

## 2. Run two peers on one machine

Two swarm peers on the same topic find each other on the local network even with no DHT, so
this works offline. `127.0.0.1:9` is a bootstrap address where nothing answers:

```sh
build/hs_cli swarm 127.0.0.1:9 my-topic 30 alice &
build/hs_cli swarm 127.0.0.1:9 my-topic 30 bob
```

Each prints its key, then within a second:

```
SWARM_OPEN 6668…fe65 via=192.168.1.20:44911 initiator=1 t=0
SWARM_DATA 6668…fe65 hello from 6668…fe65
SWARM_STATUS t=5 open=1 lan_rx=2 lan_connects=1 dht_nodes=0 66681631:0
```

`swarm <bootstrap> <topic> <seconds> [name]`: the topic is the BLAKE2b-256 hash of the word
you give, and the name picks a fixed identity (its keypair is derived from the hash of the
name). Every 5 s each peer prints `SWARM_STATUS`, which lists the peers it has heard from and
how many seconds ago. Use `public` as the bootstrap to join the public HyperDHT network (needs
outbound UDP).

## 3. Talk to a Node.js peer

The tests use the reference modules from `ref/node_modules`:

```sh
mkdir ref && (cd ref && npm i hyperdht hyperswarm udx-native b4a sodium-universal)
BOOTSTRAP=127.0.0.1:9 TOPIC=my-topic SECONDS=30 SEED=carol node tests/node/swarm.js &
build/hs_cli swarm 127.0.0.1:9 my-topic 30 alice
```

`tests/node/swarm.js` is a plain Hyperswarm peer plus the LAN adapter
[`js/hs-lan.js`](../js/hs-lan.js), which is what lets it meet the C peer without a DHT. With a
DHT (the public one, or a testnet, see [Testing](testing.md)) any unmodified Hyperswarm peer
connects too: in Node, join `crypto_generichash(topicWord)`, which equals `hs_hash()` in C.

## 4. Use it in your own ESP-IDF project

Tested with ESP-IDF v5.5 on the ESP32 (esp32s3 also builds).

1. **Add the component and libsodium.** Copy or submodule `components/hyperdht`, then in your
   project's `CMakeLists.txt`, before `project()`:

   ```cmake
   set(EXTRA_COMPONENT_DIRS path/to/components/hyperdht)
   ```

   and add libsodium: put a checkout of
   [`idf-extra-components/libsodium`](https://github.com/espressif/idf-extra-components/tree/master/libsodium)
   in `EXTRA_COMPONENT_DIRS` (this is how everything here was built), or use the component
   registry with `idf.py add-dependency espressif/libsodium` (not tested: the registry wasn't
   reachable from the build environment).
   In your `main` component, add `hyperdht` to `PRIV_REQUIRES`.

2. **Give lwIP enough sockets.** The defaults (10) are too few. In `sdkconfig.defaults`:

   ```
   CONFIG_LWIP_MAX_SOCKETS=32
   CONFIG_LWIP_MAX_UDP_PCBS=32
   CONFIG_HS_BIRTHDAY_SOCKETS=16
   CONFIG_LWIP_UDP_RECVMBOX_SIZE=32
   ```

   See [Configuration](configuration.md#sockets) for how to size these.

3. **Run the node in its own task** with a 16–24 KB stack, after the network is up. Everything
   (callbacks included) runs in that task; see [Threading](architecture.md#threading).

4. **Keep the identity.** Generate a 32-byte seed with `esp_fill_random` on first boot, store it
   in NVS and derive the keypair with `hs_keypair_from_seed`. The
   [smart switch firmware](../examples/smart-switch/esp32/main/main.c) does exactly this.

The smart switch example is a complete ESP-IDF project (Wi-Fi, NVS identity, GPIO output,
allowlist from menuconfig) and the easiest starting point.

## 5. Write a program

A swarm peer that greets every peer it meets on a topic:

```c
#include <stdio.h>
#include "hs_swarm.h"

static hs_loop_t loop;
static hs_hyperdht_t hd;
static hs_swarm_t sw;

static void on_open(hs_conn_t *c) {
  hs_conn_write(c, (const uint8_t *) "hello\n", 6);
}

static void on_data(hs_conn_t *c, const uint8_t *data, size_t len) {
  printf("%.*s", (int) len, (const char *) data); // ordered bytes; frame them yourself
}

void run(const uint8_t seed[32]) {
  hs_loop_init(&loop);
  hs_crypto_init();

  hs_keypair_t kp;
  hs_keypair_from_seed(&kp, seed);       // the same seed always gives the same public key

  hs_hyperdht_opts_t opts = {.keypair = &kp}; // bootstrap NULL = public HyperDHT
  hs_hyperdht_init(&hd, &loop, &opts);

  hs_conn_callbacks_t ccb = {.on_open = on_open, .on_data = on_data};
  hs_swarm_init(&sw, &hd, &kp, NULL, &ccb, NULL);

  uint8_t topic[32];
  hs_hash(topic, (const uint8_t *) "my-topic", 8);
  hs_swarm_join(&sw, topic, true, true); // be found and look for others

  hs_loop_run(&loop, 0);                 // until hs_loop_stop()
  hs_swarm_destroy(&sw);
  hs_hyperdht_destroy(&hd);
}
```

Next: add an allowlist (`firewall` in `hs_swarm_callbacks_t`) and a message format, as the
[smart switch](../examples/smart-switch/switch.c) does, and read the [API reference](api.md)
for flow control and error handling.
