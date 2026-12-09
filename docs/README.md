# hyperswarm-esp32 documentation

hyperswarm-esp32 is a C implementation of [HyperDHT](https://github.com/holepunchto/hyperdht)
and [Hyperswarm](https://github.com/holepunchto/hyperswarm) topics for the ESP32 (as an ESP-IDF
component) and Linux. It speaks the same wire protocol as the Node.js reference, so an ESP32
running it can connect to Node peers and to the public HyperDHT network. Connections are
end-to-end encrypted, addressed by public key and work through home routers without port
forwarding or a cloud server. Peers on the same local network also find each other directly,
with or without Internet access.

## Pages

| Page | Read it when you want to |
| --- | --- |
| [Getting started](getting-started.md) | build it, run two peers, put it on an ESP32 |
| [Smart switch example](../examples/smart-switch/README.md) | see a complete device: pairing, commands, ESP32 firmware |
| [API reference](api.md) | look up a function, callback, field or error code |
| [Configuration](configuration.md) | tune memory, sockets and limits (Kconfig and compile-time options) |
| [LAN discovery and offline operation](lan-discovery.md) | understand how local peers find each other, or talk to it from Node |
| [Architecture](architecture.md) | find your way around the source, the event loop and the connection lifecycle |
| [Testing](testing.md) | run the interop tests, the NAT testbed and the emulated ESP32 scenarios |
| [Protocol notes](PROTOCOL.md) | see the wire formats as implemented (compact-encoding, dht-rpc, Noise, UDX) |

## Concepts in one page

**Keypair = identity.** Every peer has an Ed25519 keypair. The public key (32 bytes) is its
address: you connect to a public key, not to an IP. A device should create its keypair once
and keep it (for example in NVS), so that its address never changes.

**The DHT finds peers.** HyperDHT is a distributed hash table run by its users; the public one
is reachable through three bootstrap nodes. A server *announces* itself (signed, at the 3 DHT
nodes closest to the hash of its public key) and a client *looks it up*. Those DHT nodes then
relay the encrypted handshake between the two, and help them punch through their NATs. After
that, all traffic flows directly between the two peers; the DHT never sees it.

**Topics group peers.** With `hs_swarm`, peers *join* a 32-byte topic (usually the hash of a
name or secret) as server (be found), client (look for others) or both. Every peer found on the
topic is connected once, whichever side started.

**Holepunching and NAT types.** Most home routers keep the same external port for a socket
("consistent" NAT): those always connect. Some routers, and many mobile carriers, pick a new
port per destination ("random" NAT): a random NAT can reach a consistent one by trying many
ports at once, but two random NATs cannot reach each other. This is a limit of HyperDHT itself,
not of this port.

**Local network.** Peers on the same LAN also announce their topics there by broadcast and
connect directly. This keeps a home working when its Internet connection is down. See
[LAN discovery](lan-discovery.md).

**Access control.** Knowing a topic only lets a peer *find* you. Decide who may *connect* with
the `firewall` callback (an allowlist of public keys). The handshake proves each side's public
key, so the allowlist can't be bypassed by spoofing an address.

## Status

- Wire-compatible with `hyperdht` 6.x and `hyperswarm` 4.x, tested against them (see [Testing](testing.md)).
- Tested on Linux and on emulated ESP32s (Espressif QEMU) behind emulated NATs. **Not yet tested on
  real ESP32 hardware or on the public DHT**: everything ran against a local HyperDHT testnet.
- IPv4 only (HyperDHT's DHT messages carry IPv4 addresses only).
- Not implemented: relaying a connection through a third peer when holepunching is impossible
  (random NAT on both sides), unannouncing on leave (records simply expire), mutable/immutable
  DHT storage.
