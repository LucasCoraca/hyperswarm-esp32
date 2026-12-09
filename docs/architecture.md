# Architecture

How the code is organised, how it runs, and who owns what. Read this before changing the library
or before running it alongside other tasks on an ESP32.

## Source map

Everything is in one component, `components/hyperdht`. The Linux build (root `CMakeLists.txt`)
compiles the same files.

| File | Layer | What it does |
| --- | --- | --- |
| `hs_loop.c` | platform | event loop: timers, nonblocking UDP sockets, `select()` |
| `hs_cenc.c` | encoding | compact-encoding (varints, buffers, IPv4 addresses) |
| `hs_crypto.c` | crypto | Noise IK handshake, secret-stream (XChaCha20-Poly1305 secretstream), hashes, keys; uses libsodium |
| `hs_messages.c` | encoding | HyperDHT messages: handshake, holepunch, announce, peer records |
| `hs_udx.c` | transport | UDX: reliable streams over UDP (sequencing, ACKs, retransmit, congestion window) |
| `hs_dht.c` | DHT | dht-rpc: requests/replies, routing table, iterative queries, bootstrap, NAT sampling |
| `hs_puncher.c` | NAT | holepunching: consistent punch, random-NAT probes, birthday sockets |
| `hs_conn.c` | HyperDHT | the node (`hs_hyperdht_t`) and client connections: lookup, handshake through relays, direct/LAN attempts, holepunch, keepalive/idle timeout |
| `hs_server.c` | HyperDHT | servers: announcing, answering handshakes and holepunch requests, slots |
| `hs_swarm.c` | Hyperswarm | topics, peer table, dedupe, retries, firewall, LAN discovery |

Headers in `include/` mirror the files. `hs_hyperdht.h` and `hs_swarm.h` are the public API
([reference](api.md)); the others are usable but lower level.

Outside the component:

- `tools/hs_cli.c`: command-line peer, used by all tests.
- `esp32/hs-node`: the same peer as an ESP-IDF app.
- `js/hs-lan.js`: LAN discovery for Node peers.
- `examples/smart-switch`: an example application.
- `tests/`: unit and interop tests, plus the NAT testbed ([testing](testing.md)).

## Layers

```
 hs_swarm      topics ─ peer table ─ retries ─ firewall ─ LAN beacons
     │
 hs_server / hs_conn   announce, lookup, handshake, holepunch, keepalive
     │                     │
 hs_dht (dht-rpc)      hs_puncher
     │                     │
 hs_udx (streams)  ── one UDP socket shared by DHT and streams ──
     │
 hs_loop               timers + UDP sockets + select()
```

All protocol traffic shares the DHT socket, as in the Node implementation: dht-rpc packets and
UDX packets have different first bytes, so one socket carries both. Holepunching may open extra
sockets (birthday sockets for random NATs); a connection made through one of them keeps it.

## The event loop

`hs_loop_t` is single-threaded and owns:

- **timers**: a list sorted by due time. One-shot; a callback re-arms its timer with
  `hs_timer_start`.
- **sockets**: nonblocking UDP. Each pass waits in `select()` until the next timer or a packet,
  then reads up to 32 datagrams per socket into one shared receive buffer.

One pass (`hs_loop_run_once(loop, max_wait_ms)`):

1. Run due timers.
2. Free sockets closed since the last pass.
3. Wait until data arrives, the next timer is due or `max_wait_ms` passes.
4. Deliver datagrams to their socket callbacks.
5. Run due timers again.

Everything (DHT replies, stream data, your `on_open`/`on_data`/`on_close`) is called from
steps 1, 4 and 5, so it all runs on the loop's thread, one callback at a time. Callbacks must
not block: a blocking callback delays every connection's retransmits and keepalives.

On ESP-IDF, `select()` and sockets are lwIP's. `hs_now_ms()` uses `esp_timer` on ESP-IDF and
`CLOCK_MONOTONIC` on Linux.

## Threading

**No function in the library is thread-safe.** Call them only from the task that runs the loop,
or while that task is guaranteed not to be inside `hs_loop_run_once`.

Ways to work with other tasks (a button handler, a sensor task, an HTTP server):

**1. Run the loop in short passes and check a queue between them.** Simplest when you write
the loop task yourself:

```c
static QueueHandle_t cmds;               // xQueueCreate(8, sizeof(cmd_t)) at startup

static void hs_task(void *arg) {
  // ... hs_loop_init, hs_hyperdht_init, hs_swarm_init, join ...
  for (;;) {
    hs_loop_run_once(&loop, 50);         // at most 50 ms per pass
    cmd_t cmd;
    while (xQueueReceive(cmds, &cmd, 0) == pdTRUE) handle_cmd(&cmd);  // library calls OK here
  }
}

// any other task:
cmd_t cmd = {.kind = CMD_TOGGLE};
xQueueSend(cmds, &cmd, 0);
```

The wait in `hs_loop_run_once` is the latency other tasks see: 50 ms costs very little CPU on an
ESP32, and an idle loop wakes up at least that often anyway for timers.

**2. Poll the queue from a timer.** Same idea, for when the loop task is `hs_loop_run`:

```c
static hs_timer_t poll;

static void on_poll(hs_timer_t *t) {
  cmd_t cmd;
  while (xQueueReceive(cmds, &cmd, 0) == pdTRUE) handle_cmd(&cmd);
  hs_timer_start(t, 50);
}

hs_timer_init(&loop, &poll, on_poll, NULL);
hs_timer_start(&poll, 50);
hs_loop_run(&loop, 0);
```

**3. Going the other way** (an event from the network driving hardware): do the hardware work
in the callback if it's quick (setting a GPIO is). Otherwise post to a queue that another task
reads.

`hs_loop_stop` is not safe from another task either; send it a command instead.

## Connection lifecycle

```
 hs_connect ──► FINDING ──► HANDSHAKING ──► HOLEPUNCHING ──► CONNECTING ──► OPEN ──► CLOSED
               (lookup)     (via relays,    (only when no     (UDX stream,    on_open    on_close
                             or direct)      direct path)      secret-stream             once
                                                               headers)
```

- **Direct first.** With `hs_connect_ex` addresses, or a peer the swarm saw on the LAN, the
  handshake goes straight to that address, and the DHT lookup only starts if it fails.
- **Same network.** When the handshake reply shows both peers behind the same public IP, the
  client also pings the server's local addresses, racing the holepunch; the first path that
  works is used.
- **Timeouts.** The whole connect has `connect_timeout_ms`. Once open, keepalives go out every
  5 s, and a connection that receives nothing for `HS_CONN_IDLE_TIMEOUT_MS` (20 s) closes with
  `HS_UDX_ERR_TIMEOUT`.
- **Servers** follow the same path from the handshake on: a connection object is made per
  accepted handshake, and `on_connection` gets it when its stream is connected.

`on_close` is called exactly once, for every connection that was handed to you, whether it
opened or not, including when you call `hs_conn_destroy` and when the node or swarm is destroyed.
That is where to free `c->data`.

## Ownership and memory

- **Connections** are `calloc`'d per connection and freed by the loop *after* `on_close` returns,
  so a callback can safely destroy the connection it was called for. Don't use the pointer once
  `on_close` has run.
- **Sockets:** the node owns the DHT socket. The puncher owns birthday sockets until a
  connection is made through one; the connection then owns that socket and closes it on close.
  `hs_udp_close` only marks a socket. The loop closes and frees it on its next pass, so it's
  safe to close the socket whose callback is running.
- **Received data** passed to `on_data` points into a buffer reused for the next datagram; copy
  what you keep.
- **Sends** are copied into the stream's queue; `hs_conn_write` returns -1 rather than queue past
  the hard limit (`on_drain` tells you when to retry).
- **Fixed-size tables** (routing table, swarm topics and peers, server slots) are sized at
  compile time ([configuration](configuration.md)), so memory grows only with live connections.

## Differences from the Node implementation

- IPv4 only, like HyperDHT itself today.
- No `mutable`/`immutable` storage commands (not needed for connecting).
- Fewer birthday sockets on the ESP32 (16 by default against Node's 256), because of lwIP's
  socket limit; connecting between two random NATs therefore succeeds less often.
- The swarm's LAN discovery is an addition: [LAN discovery](lan-discovery.md).
