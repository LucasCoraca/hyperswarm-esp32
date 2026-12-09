# LAN discovery and offline operation

Hyperswarm finds peers through the DHT, which is on the Internet. Without help, two devices in
the same room can't even find each other while the Internet is down. `hs_swarm` therefore also
announces its topics on the local network and connects to peers it finds there directly.

LAN discovery is an addition of this project, not part of the Hyperswarm protocol. Plain
Hyperswarm peers ignore the beacons and are still reached through the DHT when online. Node
peers get the same behaviour from [`js/hs-lan.js`](../js/hs-lan.js).

## How it works

1. **Beacons.** For every joined topic, each peer broadcasts a 72-byte UDP packet to
   `255.255.255.255:49738`. It does this right away when joining (asking others to answer at
   once), then every 5–6 s.
2. **Recognising.** A peer that has joined the same topic can check the beacon's tag. If it
   matches, it recovers the sender's public key and DHT port. Other peers can't tell what
   the beacon is for.
3. **Connecting.** If we look for peers on that topic (client) and the sender is found there
   (server), we send HyperDHT's normal handshake straight to the sender's DHT socket at the
   beacon's source address. The handshake is the same message a DHT relay would forward, and
   HyperDHT servers answer it directly, both this port and Node's. The connection then runs
   over the LAN.
4. **Remembering.** The address is kept for 20 s after the last beacon. Every connection
   attempt to that peer during that time, including reconnects, goes to the LAN address first,
   with a DHT lookup as the fallback.

Who dials: when both peers are client and server on the topic, only the one with the greater
public key connects at first. The other connects only if nothing has happened after about
12 s. That avoids two crossing handshakes. If they cross anyway, the swarm's duplicate rule
keeps one.

## Beacon format

All integers little-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | `"HSLB"` |
| 4 | 1 | version, `1` |
| 5 | 1 | flags: `1` server on this topic, `2` client on this topic, `4` "answer now" |
| 6 | 16 | nonce, random per beacon |
| 22 | 16 | tag = BLAKE2b-128(key = topic, message = `"hs-lan-tag"` ‖ nonce) |
| 38 | 32 | encrypted public key = public key XOR BLAKE2b-256(key = topic, message = `"hs-lan-key"` ‖ nonce) |
| 70 | 2 | port of the sender's DHT socket |

BLAKE2b here is `crypto_generichash(out, outlen, message, messagelen, key = topic, keylen = 32)`;
the labels are the 10 ASCII bytes shown, without a terminator. A receiver tries the tag of
each of its topics, so it never learns anything about topics it hasn't joined. A peer answers
"answer now" beacons with its own at most once per second.

## What this means for security

- **The handshake is the authentication.** The beacon is only a hint. Connecting runs the same
  Noise IK handshake as over the Internet, which proves both public keys. A fake beacon can at
  most make a device send one handshake to a wrong address.
- **Use an allowlist.** Knowing the topic lets someone *find* your devices on the LAN and on the
  DHT. Decide who may *connect* with the swarm's `firewall` callback (see the
  [smart switch](../examples/smart-switch/README.md)).
- **What a stranger on your network sees:** that some device at a given IP sends beacons of this
  protocol (the `"HSLB"` header and the port). The nonce changes every time, so beacons can't
  be linked to a topic or to each other except by IP address.

## Offline behaviour

What happens when the Internet is down, from boot:

- **DHT.** Bootstrap fails, and `on_ready` still fires with an empty routing table. The node keeps
  retrying in the background (every 30 s while the table is small). Servers keep trying to
  announce every few seconds.
- **Servers** accept direct handshakes before their first successful announce, so LAN peers
  can connect immediately.
- **Swarm.** LAN discovery doesn't depend on the DHT: beacons start at `hs_swarm_join`. In the
  tests, an ESP32 that booted with no Internet had connected to every peer on its LAN within
  10 s.
- **Existing LAN connections** don't notice the outage at all.
- **Connections over the Internet** close within about 20 s with `ETIMEDOUT`: nothing has arrived
  for 20 s, despite keepalives every 5 s.
- **When the Internet returns,** announces succeed again and remote peers reconnect; in the tests
  this took 5–30 s.

## Node.js adapter

```js
const Hyperswarm = require('hyperswarm')
const LanDiscovery = require('./js/hs-lan.js')

const swarm = new Hyperswarm({ keyPair })
const lan = new LanDiscovery(swarm)            // options: { port: 49738 }
swarm.join(topic, { server: true, client: true })
await lan.join(topic, { server: true, client: true })
// ...
lan.leave(topic)
lan.destroy()                                  // before swarm.destroy()
```

`lan.stats` counts beacons received and LAN connects. The adapter needs `sodium-universal`
and `b4a`, which Hyperswarm already depends on. It connects through
`dht.connect(publicKey, { relayAddresses: [lanAddress] })`, using Hyperswarm 4.x internals
(`_upsertPeer`, `_connect`). A future Hyperswarm release may need small changes.

## Limits

- **One subnet.** Broadcasts don't cross routers. Networks that isolate Wi-Fi clients from each
  other (guest networks, some mesh systems) block them.
- **IPv4 only.**
- **Port 49738** must be free. Several programs on one computer can share it (`SO_REUSEADDR` /
  `SO_REUSEPORT`). Set `sw->lan_port` (C) or `{ port }` (Node) to use another one; every peer on
  the LAN must use the same.
- **Disabling it:** `sw->lan = false` before the first `hs_swarm_join`. For a plain `hs_connect`
  you can still pass addresses you know yourself to `hs_connect_ex`.
