# API reference

All public declarations are in `components/hyperdht/include/`. Include `hs_swarm.h` for
everything (it includes `hs_hyperdht.h`, which includes the rest).

- [Rules that apply everywhere](#rules-that-apply-everywhere)
- [Event loop: `hs_loop.h`](#event-loop-hs_looph)
- [Keys, hashing and addresses](#keys-hashing-and-addresses)
- [Node: `hs_hyperdht_t`](#node-hs_hyperdht_t)
- [Connections: `hs_conn_t`](#connections-hs_conn_t)
- [Servers: `hs_server_t`](#servers-hs_server_t)
- [Swarm and topics: `hs_swarm_t`](#swarm-and-topics-hs_swarm_t)
- [Error codes](#error-codes)

## Rules that apply everywhere

- **One thread.** A loop and everything attached to it (node, servers, connections, swarm) must
  be used from the thread or FreeRTOS task that runs the loop. Callbacks run in that task too.
  Nothing is thread-safe. See [Threading](architecture.md#threading) for talking to it from
  other tasks.
- **Callbacks may call the API**, including `hs_conn_destroy` on the connection they were called
  for. Objects are freed on the next loop iteration, not inside your callback.
- **Statics or long-lived memory.** `hs_loop_t`, `hs_hyperdht_t` and `hs_swarm_t` are owned by
  you and must stay at the same address while in use. Connections and servers are allocated by
  the library.
- **Return values:** `0` = success and `-1` = failure unless stated otherwise. Errors passed to
  callbacks are the negative [error codes](#error-codes); `hs_strerror(err)` names them.

## Event loop: `hs_loop.h`

A single-threaded loop of timers and UDP sockets (`select()`), on POSIX and on ESP-IDF's lwIP.

| Function | |
| --- | --- |
| `int hs_loop_init(hs_loop_t *loop)` | Initialise. |
| `void hs_loop_run(hs_loop_t *loop, uint32_t timeout_ms)` | Run until `hs_loop_stop()`, or for `timeout_ms` (0 = no limit). |
| `int hs_loop_run_once(hs_loop_t *loop, uint32_t max_wait_ms)` | One iteration: due timers, then wait at most `max_wait_ms` for packets. Use it to interleave your own work. |
| `void hs_loop_stop(hs_loop_t *loop)` | Make `hs_loop_run` return (callable from a callback). |
| `void hs_loop_destroy(hs_loop_t *loop)` | Free the loop's buffers (after destroying everything on it). |
| `uint64_t hs_now_ms(void)` | Monotonic milliseconds. |

**Timers** are one-shot; start them again from the callback to repeat.

```c
static void tick(hs_timer_t *t) { /* t->data */ hs_timer_start(t, 1000); }
static hs_timer_t timer;
hs_timer_init(&loop, &timer, tick, my_data);
hs_timer_start(&timer, 1000);   // restarting an active timer reschedules it
hs_timer_stop(&timer);
```

UDP sockets (`hs_udp_bind`, `hs_udp_send`, …) are also in this header; the library uses them
internally and applications rarely need them.

## Keys, hashing and addresses

From `hs_crypto.h` and `hs_cenc.h`:

| | |
| --- | --- |
| `int hs_crypto_init(void)` | Initialise libsodium and the protocol constants. Call once before anything else (`hs_hyperdht_init` calls it as well). |
| `void hs_keypair_generate(hs_keypair_t *kp)` | New random Ed25519 keypair. |
| `void hs_keypair_from_seed(hs_keypair_t *kp, const uint8_t seed[32])` | Deterministic keypair from a 32-byte seed; the same as `DHT.keyPair(seed)` in Node. |
| `void hs_hash(uint8_t out[32], const uint8_t *data, size_t len)` | BLAKE2b-256. Topics are usually `hs_hash(name)`; in Node, `crypto_generichash(out32, name)`. |
| `hs_keypair_t` | `{ uint8_t public_key[32]; uint8_t secret_key[64]; }` |
| `hs_addr_t` | `{ uint32_t host; uint16_t port; }`. `host` holds the IPv4 bytes in network order: `a.b.c.d` is `a \| b<<8 \| c<<16 \| d<<24`. |
| `hs_addr_t hs_addr_make(a, b, c, d, port)` | Build an address. |
| `bool hs_addr_parse(const char *s, hs_addr_t *out)` | Parse `"a.b.c.d:port"` or `"a.b.c.d"`. |
| `int hs_addr_host_str(const hs_addr_t *a, char out[16])` | Write `"a.b.c.d"`; returns its length. |
| `bool hs_addr_eq(const hs_addr_t *a, const hs_addr_t *b)` | Compare. |

## Node: `hs_hyperdht_t`

A HyperDHT node: the DHT client plus everything that connects. One per device is enough;
servers, connections and swarms all hang off it.

```c
int  hs_hyperdht_init(hs_hyperdht_t *hd, hs_loop_t *loop, const hs_hyperdht_opts_t *opts);
void hs_hyperdht_destroy(hs_hyperdht_t *hd);   // closes its servers and connections
```

`hs_hyperdht_opts_t` (zero-initialise it; `opts` may be `NULL`):

| Field | Meaning |
| --- | --- |
| `const hs_addr_t *bootstrap; int nbootstrap;` | Bootstrap nodes. `NULL` = the public ones (`HS_PUBLIC_BOOTSTRAP`). |
| `uint16_t port` | Local UDP port of the DHT socket. 0 = any free port. |
| `const hs_keypair_t *keypair` | Default keypair for `hs_connect`/`hs_server_listen` when they get `NULL`. `NULL` = random. |
| `uint32_t connect_timeout_ms` | Give up on a connection attempt after this long. 0 = 40000 (punching a random NAT alone can take 35 s). |
| `bool lan` | Currently ignored: the same-LAN shortcut is always on. Set `hd->lan = false` after init to disable it. |

Fields of `hs_hyperdht_t` you may use:

| Field | |
| --- | --- |
| `void (*on_ready)(hs_hyperdht_t *hd)` | Called once the first bootstrap round finishes, successfully or not (offline it runs with an empty routing table and keeps retrying). **Set it before `hs_hyperdht_init`**, which keeps it. |
| `void *data` | Yours. Also kept by `hs_hyperdht_init`. |
| `hs_keypair_t default_keypair` | |
| `hs_dht_t dht` | The DHT; `dht.nnodes` is the routing table size, `dht.socket->port` the local port. |
| `struct stats` | Counters: `punches_consistent`, `punches_random`, `punches_open`, `lan`, `direct`. |

## Connections: `hs_conn_t`

An encrypted, reliable, ordered byte stream to a peer identified by its public key (Noise IK
handshake, then XChaCha20-Poly1305 secret-stream over UDX), plus unordered datagrams.

### Opening

```c
hs_conn_t *hs_connect(hs_hyperdht_t *hd, const uint8_t remote_public_key[32],
                      const hs_keypair_t *keypair,          // NULL = hd's default keypair
                      const hs_conn_callbacks_t *cb, void *data);

hs_conn_t *hs_connect_ex(hs_hyperdht_t *hd, const uint8_t remote_public_key[32],
                         const hs_keypair_t *keypair, const hs_conn_callbacks_t *cb, void *data,
                         const hs_connect_opts_t *opts);
```

Both return immediately (`NULL` only if the connection can't be allocated); the result arrives as `on_open` or
`on_close`. `hs_connect` finds the peer through the DHT. `hs_connect_ex` can first try
addresses where the peer's DHT socket may be reachable directly, such as one found on the LAN:

| `hs_connect_opts_t` | |
| --- | --- |
| `const hs_addr_t *direct; int ndirect;` | Send the handshake straight to these (copied; up to 6). |
| `bool no_lookup` | Don't fall back to a DHT lookup if none of them answers. |

### Callbacks

`hs_conn_callbacks_t`; every member is optional.

| Callback | When |
| --- | --- |
| `on_open(c)` | The connection is ready; you can write. |
| `on_data(c, data, len)` | Bytes from the peer, in order. **Write boundaries are not preserved** (large writes are split into frames, other implementations frame differently): use your own framing, such as newlines or a length prefix. |
| `on_message(c, data, len)` | A datagram from `hs_conn_send_message` (unordered, may be lost). |
| `on_end(c)` | The peer ended its side. Call `hs_conn_end(c)` to finish ours (the swarm does this for you if you don't set `on_end`). |
| `on_drain(c)` | The send queue went below half its high-water mark after a write returned 0. |
| `on_close(c, err)` | Exactly once per connection, opened or not. `err` is 0 for a clean close or a local destroy, otherwise an [error code](#error-codes). **`c` is freed after this returns:** free whatever you attached to `c->data` here and keep no pointer to `c`. |

### Using

| Function | |
| --- | --- |
| `int hs_conn_write(hs_conn_t *c, const uint8_t *data, size_t len)` | All or nothing. `1` = queued, keep writing. `0` = queued, but wait for `on_drain` before writing more. `-1` = nothing was queued: not open, ended, or the queue is over its hard limit (`HS_UDX_MAX_QUEUED_HARD`). |
| `int hs_conn_send_message(hs_conn_t *c, const uint8_t *data, size_t len)` | Unreliable datagram, at most 1128 bytes. Returns `-1` if not open or too big. |
| `void hs_conn_end(hs_conn_t *c)` | Finish our side after queued data is delivered; the connection closes once both sides have ended. |
| `void hs_conn_pause(hs_conn_t *c)` / `hs_conn_resume(c)` | Read backpressure: while paused, the receive window closes and the peer stops sending. `on_data` may still run for the rest of the packet being processed. Typical use: pause when your own output is full, resume on its drain. |
| `void hs_conn_destroy(hs_conn_t *c)` | Close now (`on_close(c, 0)` runs). |

Useful fields: `remote_public_key[32]`, `is_initiator`, `state` (`HS_CONN_FINDING`,
`HANDSHAKING`, `HOLEPUNCHING`, `CONNECTING`, `OPEN`, `CLOSED`), `data` (yours),
`stream->remote` (the peer's current UDP address).

A connection that receives nothing at all for 20 s (`HS_CONN_IDLE_TIMEOUT_MS`) closes with
`ETIMEDOUT`. Idle connections send a keepalive every 5 s, so this only happens when the peer or
the path is gone.

## Servers: `hs_server_t`

Accepts connections to a keypair. The swarm creates one for you; use it directly for a
plain HyperDHT server.

```c
hs_server_t *hs_server_create(hs_hyperdht_t *hd, const hs_server_callbacks_t *cb, void *data);
int  hs_server_listen(hs_server_t *s, const hs_keypair_t *keypair); // NULL = hd's default keypair
void hs_server_close(hs_server_t *s);
```

`hs_server_listen` returns `-1` if this server already listens or another server uses the same
keypair. The server announces itself to the 3 closest DHT nodes, checks them every 3 s and
announces again when they stop answering or every ~5 minutes. Before its first announce (or
while offline) it is already reachable by direct handshakes, such as from the LAN.

`hs_server_close` stops announcing, aborts handshakes in progress and frees the server.
Connections it has already handed to you stay open.

| `hs_server_callbacks_t` | |
| --- | --- |
| `on_connection(s, c)` | A client completed the handshake. **Set `c->cb` (and `c->data`) here**; `on_open` follows. |
| `on_listening(s)` | Once, after the first announce attempt (also when it reached no DHT node; it keeps retrying). |
| `on_announced(s)` | After every announce round (the relays in `s->relays[0..nrelays)` may have changed). |
| `firewall(s, remote_public_key)` | Return `false` to refuse this peer before anything is sent to it. |

Fields: `keypair`, `data` (yours), `listening`, `nrelays`. At most 8 handshakes
(`HS_SERVER_MAX_SLOTS`) are in progress at once; further handshakes get no answer until a slot
frees, and the client retries through another relay or later.

## Swarm and topics: `hs_swarm_t`

Hyperswarm's model: join topics, and every peer found on them is connected once. One keypair
is used for the swarm's server and all its outgoing connections. Peers on the same LAN are
also found directly (see [LAN discovery](lan-discovery.md)).

```c
int  hs_swarm_init(hs_swarm_t *sw, hs_hyperdht_t *hd, const hs_keypair_t *keypair, // NULL = hd's default
                   const hs_swarm_callbacks_t *cb,      // may be NULL
                   const hs_conn_callbacks_t *conn_cb,  // events of every connection
                   void *data);
int  hs_swarm_join(hs_swarm_t *sw, const uint8_t topic[32], bool server, bool client);
void hs_swarm_leave(hs_swarm_t *sw, const uint8_t topic[32]);
void hs_swarm_refresh(hs_swarm_t *sw);
void hs_swarm_destroy(hs_swarm_t *sw);
```

- **`hs_swarm_join`**: `server` = announce ourselves so others can find us; `client` = look up
  the topic and connect to the peers announced there. Joining again changes the flags. Returns
  `-1` when `HS_SWARM_MAX_TOPICS` (4) topics are joined or the server can't listen.
- **`hs_swarm_leave`**: stop looking up, announcing and beaconing that topic. Open connections
  stay; DHT records expire by themselves (about 20 minutes).
- **`hs_swarm_refresh`**: run a lookup/announce round for every topic now (they also run every
  `refresh_ms`).
- **`hs_swarm_destroy`**: leave all topics and close every connection (`on_close(c, 0)` runs for
  open ones), then close the server. Call it before `hs_hyperdht_destroy`.

| `hs_swarm_callbacks_t` | |
| --- | --- |
| `on_connection(sw, c)` | A connection to a new peer opened (just before `conn_cb.on_open`). `c->is_initiator` tells which side dialled. |
| `on_update(sw, topic, peers)` | A topic finished a lookup round; `peers` = records seen. |
| `on_connect_failed(sw, public_key, err, attempt)` | An outgoing attempt failed before opening (diagnostics). |
| `firewall(sw, public_key)` | Allowlist: return `false` to refuse a peer. Asked for incoming and outgoing connections. |

**Don't replace `c->cb`** on swarm connections: the swarm routes their events to `conn_cb`.
`c->data` is yours.

Behaviour:

- **One connection per peer.** If both sides dial each other, the same rule as Hyperswarm keeps
  one: the connection started by the peer with the greater public key wins.
- **Reconnecting.** A failed attempt is retried after about 1, 5 and 15 s (with jitter). A peer
  that answers "try later" (the random-NAT punch rate limit) is retried every 20–40 s, up to 12
  times. After that, the next lookup that finds the peer starts over.
- **Fields you may set** after `hs_swarm_init`: `max_peers` (≤ `HS_SWARM_MAX_PEERS`, 16),
  `refresh_ms` (default 10 minutes), and before the first join: `lan` (`false` disables LAN
  discovery) and `lan_port` (default 49738).
- **State you may read:** `peers[0..npeers)` (`public_key`, `conn`) and
  `stats` (`client_opened`, `server_opened`, `duplicates`, `failed`, `retries`, `announces`,
  `lan_beacons_rx`, `lan_connects`).

## Error codes

`hs_strerror(err)` returns the name in the second column; the names match the Node error codes.

| Constant | Name | Meaning |
| --- | --- | --- |
| `HS_E_PEER_NOT_FOUND` (-201) | `PEER_NOT_FOUND` | No announcement for this key in the DHT. |
| `HS_E_CONNECTION_FAILED` (-202) | `PEER_CONNECTION_FAILED` | Announced, but no relay got a handshake through. |
| `HS_E_HANDSHAKE_INVALID` (-203) | `HANDSHAKE_INVALID` | The Noise handshake failed. |
| `HS_E_SERVER_ERROR` (-204) | `SERVER_ERROR` | The server refused (version mismatch, bad payload). |
| `HS_E_CANNOT_HOLEPUNCH` (-205) | `CANNOT_HOLEPUNCH` | Neither side is reachable and the server can't holepunch. |
| `HS_E_HOLEPUNCH_ABORTED` (-206) | `HOLEPUNCH_ABORTED` | Holepunching was abandoned (also: random NAT on both sides). |
| `HS_E_HOLEPUNCH_TIMEOUT` (-207) | `HOLEPUNCH_PROBE_TIMEOUT` | The NAT probes got no answer. |
| `HS_E_DOUBLE_RANDOM_NAT` (-208) | `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS` | Both NATs randomise ports: impossible. |
| `HS_E_TIMEOUT` (-209) | `CONNECT_TIMEOUT` | `connect_timeout_ms` elapsed. |
| `HS_E_STREAM` (-210) | `STREAM_ERROR` | The stream failed before opening. |
| `HS_E_PEER_BUSY` (-211) | `PEER_BUSY` | "Try later": the peer (or we) hit the random-NAT punch rate limit, or all its handshake slots are busy. |
| `HS_UDX_ERR_RESET` (-104) | `ECONNRESET` | The peer closed the connection abruptly. |
| `HS_UDX_ERR_TIMEOUT` (-110) | `ETIMEDOUT` | Nothing received for 20 s, or retransmissions gave up. |
| `HS_UDX_ERR_NOMEM` (-12) | `ENOMEM` | Out of memory, or the peer overran our receive window. |
