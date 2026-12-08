# HyperDHT / Hyperswarm wire protocol (as implemented here)

Derived from the reference JavaScript sources (hyperdht 6.37.0, dht-rpc 6.31.0,
noise-handshake 4.2.1, @hyperswarm/secret-stream 6.9.2, udx-native 1.22.3 /
libudx 8092cea). The JS source is the authoritative spec; this file records what
the C port relies on. All integers are little-endian unless stated.

## 1. compact-encoding primitives

| type | encoding |
|---|---|
| `uint` | `n <= 0xfc`: 1 byte. `<= 0xffff`: `0xfd` + u16. `<= 0xffffffff`: `0xfe` + u32. else `0xff` + u64 |
| `uint16` | 2 bytes LE |
| `uint32` | 4 bytes LE |
| `buffer` | `uint` length + bytes (length 0 decodes as empty buffer) |
| `fixed32/64` | raw bytes |
| `array(T)` | `uint` count + items |
| `ipv4Address` | 4 bytes IP (network order, a.b.c.d) + `uint16` LE port (6 bytes) |
| `string` | `uint` length + UTF-8 |

## 2. dht-rpc (UDP)

Every DHT datagram starts with a type byte:
`0x03` = request, `0x13` = response (`(type << 4) | version 3`).
A 1-byte datagram `0x00` is a holepunch probe (ignored by the RPC layer;
datagrams shorter than 2 bytes are never RPC).

### Request
```
u8   0x03
uint flags   (1=id, 2=token, 4=internal, 8=target, 16=value)
u16  tid
ipv4Address to          (the address we are sending to, as we see it)
[32] id                 if flags&1  (sender's node id; only non-ephemeral nodes)
[32] token              if flags&2
uint command
[32] target             if flags&8
buffer value            if flags&16
```
### Response
```
u8   0x13
uint flags   (1=id, 2=token, 4=closerNodes, 8=error, 16=value)
u16  tid
ipv4Address to          (the requester's address as seen by responder => NAT sample)
[32] id                 if flags&1
[32] token              if flags&2
array(ipv4Address) closerNodes if flags&4
uint error              if flags&8
buffer value            if flags&16
```
* Node id = `blake2b-256(ipv4Address(host,port))` (6 bytes). A response's id is
  only trusted if it equals that hash of the sender's address.
* Responses are matched by tid AND the sender address must equal the request's
  destination.
* Retries: timeout 1000 ms per attempt, default `retries = 3` (4 sends total;
  queries use 5).
* Ephemeral (firewalled) clients send from one "client" socket and never set
  the id flag. This port is always ephemeral.
* Internal commands (flag 4): PING=0, PING_NAT=1, FIND_NODE=2, DOWN_HINT=3,
  DELAYED_PING=4. Errors: UNKNOWN_COMMAND=1, INVALID_TOKEN=2.

### Iterative query (Kademlia)
k = 20, concurrency = 10 (3 until the first replies). Seed from the routing
table / bootstrap nodes; keep `closestReplies` (k best by XOR distance to the
target, only replies that carried a valid id); visit pending nodes that are
closer than the current k-th; stop when nothing is pending and nothing in flight.
Optional commit step: for each of the k closest replies send a follow-up
request using the returned token.

## 3. HyperDHT commands (non-internal)

PEER_HANDSHAKE=0, PEER_HOLEPUNCH=1, FIND_PEER=2, LOOKUP=3, ANNOUNCE=4,
UNANNOUNCE=5, MUTABLE_PUT=6, MUTABLE_GET=7, IMMUTABLE_PUT=8, IMMUTABLE_GET=9.

Namespaces: `ns = blake2b-256("hyperswarm/dht")`,
`NS[cmd] = blake2b-256(ns || u8 cmd)` for ANNOUNCE(4), UNANNOUNCE(5),
MUTABLE_PUT(6), PEER_HANDSHAKE(0), PEER_HOLEPUNCH(1), PLUGIN(10).

* target for a server key = `blake2b-256(publicKey)`.
* FIND_PEER reply value = `peer` record: `[32] publicKey, array(ipv4Address) relayAddresses`.
* LOOKUP reply value = `array(peer)` (+ optional trailing `uint bump`).
* ANNOUNCE value: `uint flags(1=peer,2=refresh,4=signature,8=bump,16=lookup)`,
  `peer`, `[32] refresh`, `[64] signature`, `uint bump`.
  Signature = Ed25519 over `NS_ANNOUNCE(32) || blake2b-256(target || nodeId ||
  token || encode(peer) || refresh-or-empty)` (the hash is a streaming
  `crypto_generichash_batch` over the concatenation).

### PEER_HANDSHAKE value
```
uint flags (1=peerAddress, 2=relayAddress)
uint mode  (0 FROM_CLIENT, 1 FROM_SERVER, 2 FROM_RELAY, 3 FROM_SECOND_RELAY, 4 REPLY)
buffer noise
ipv4Address peerAddress   if flags&1
ipv4Address relayAddress  if flags&2
```
Client sends FROM_CLIENT to a node that announced the server (found by
FIND_PEER). The node relays FROM_RELAY (peerAddress = client) to the server;
the server relays FROM_SERVER back to the node, which replies REPLY to the
client with `peerAddress = server address as seen by the node`. If the client
sent directly to the server, server replies REPLY with no peerAddress.

### PEER_HOLEPUNCH value
```
uint flags (1=peerAddress)
uint mode
uint id                (server-side holepunch slot id)
buffer payload         (encrypted holepunchPayload, see §5)
ipv4Address peerAddress if flags&1
```
Same relay path as handshake. Client sends FROM_CLIENT with
`peerAddress = server address` to the server's relay node.

## 4. Noise handshake (inside PEER_HANDSHAKE)

`Noise_IK_Ed25519_ChaChaPoly_BLAKE2b`, HASHLEN=64.
* `h` init: protocol name (33 bytes) zero-padded to 64; `ck = h`.
* prologue = `NS[PEER_HANDSHAKE]` (32 bytes) mixed into h.
* pre-message: responder static public key mixed into h.
* `mixHash(x)`: `h = blake2b-512(h || x)`.
* HKDF: HMAC-BLAKE2b (block 128, out 64); `hkdf(ck, ikm)` -> two 64-byte
  outputs; key = first 32 bytes of output 2; ck = output 1.
* DH(pub, secretKey): `scalar = clamp(sha512(seed)[0..32])`,
  `crypto_scalarmult_ed25519_noclamp(scalar, pub)`. Keys are Ed25519.
  Ephemeral keys are fresh Ed25519 key pairs.
* AEAD: chacha20poly1305-ietf, nonce = 4 zero bytes + u64 LE counter
  (only low 32 bits used), ad = h.
* msg1 (initiator): `e, es, s, ss` + encrypted payload.
  msg2 (responder): `e, ee, se` + encrypted payload.
* split: `hkdf(ck, empty)` -> k1, k2 (32 bytes each); initiator tx=k1 rx=k2.
* Handshake hash `hash` = final h (64 bytes).
* holepunchSecret = `blake2b-256(NS[PEER_HOLEPUNCH], key = hash)`.

Noise payload (compact encoding):
```
uint version (=1)
uint flags (1 holepunch, 2 addresses4, 4 addresses6, 8 udx, 16 secretStream, 32 relayThrough, 64 relayAddresses)
uint error (0 NONE, 1 ABORTED, 2 VERSION_MISMATCH, 3 TRY_LATER)
uint firewall (0 UNKNOWN, 1 OPEN, 2 CONSISTENT, 3 RANDOM)
holepunch: uint id, array({ipv4Address relayAddress, ipv4Address peerAddress})
addresses4: array(ipv4Address)
addresses6: array(ipv6Address)
udx: uint version(=1), uint features(1=reusableSocket), uint id, uint seq
secretStream: uint version(=1)
relayThrough: uint version, uint flags, [32] publicKey, [32] token
relayAddresses: array(ipv4Address)
```

## 5. Holepunch payload

Encrypted with `crypto_secretbox_easy(key = holepunchSecret)`:
`[24] random nonce || secretbox(plain)`.
```
uint flags (1 connected, 2 punching, 4 addresses, 8 remoteAddress, 16 token, 32 remoteToken)
uint error, uint firewall, uint round
array(ipv4Address) addresses  if 4
ipv4Address remoteAddress     if 8
[32] token                    if 16
[32] remoteToken              if 32
```
Holepunch token for an address = `blake2b-256(host string ASCII, key = localSecret)`.
A "holepunch" UDP probe is a single `0x00` byte (sent with TTL 5 when only
opening a NAT session, otherwise TTL 64).

NAT classification (per puncher socket): ping >= 3-4 DHT nodes from that
socket, collect the `to` field of responses. Same host:port seen 3+ times =>
CONSISTENT; all different => RANDOM.

## 6. Secret stream (on top of the UDX stream)

* Keys from the DHT Noise handshake: tx, rx (first 32 bytes), hash (64).
* `NS_INITIATOR, NS_RESPONDER, NS_SEND = namespace("hyperswarm/secret-stream", 0..2)`.
* streamId(isInitiator) = `blake2b-256(isInitiator ? NS_INITIATOR : NS_RESPONDER, key = hash)`.
* Each side first writes a frame: `u24 LE length(56) || streamId(own role)(32) ||
  secretstream header(24)` from `crypto_secretstream_xchacha20poly1305_init_push(tx)`.
* Receiver checks the id equals streamId(!its own role) and inits pull with rx.
* Data frames: `u24 LE len || crypto_secretstream push(TAG_MESSAGE)` (len = plain + 17).
* Zero-length plaintext frames are keep-alives (default every 5 s, filtered).
* Unordered messages (UDX MESSAGE packets): `[8] counter || secretbox(...)`
  with nonce = counter zero-padded to 24, key = blake2b-256(batch(NS_role, NS_SEND), key = hash).

## 7. UDX

20-byte header on every stream packet:
```
u8 0xFF magic, u8 version 1, u8 type flags, u8 data_offset
u32 remote stream id, u32 recv window (bytes), u32 seq, u32 ack
```
Type flags: DATA=1, END=2, SACK=4, MESSAGE=8, DESTROY=16, HEARTBEAT=32.
* seq counts packets, starting at 0 (hyperdht announces seq 0).
  DATA and END packets consume a seq; END may carry no payload.
  DESTROY consumes a seq. MESSAGE and pure ACKs do not.
* ack = next expected seq (cumulative). SACK: after header, pairs of
  `u32 start, u32 end` (end exclusive), up to data_offset bytes if set.
* HEARTBEAT: receiver must reply with an ACK.
* `data_offset` != 0 on DATA packets = padding length for MTU probes; payload
  starts after the padding.
* Base MTU 1200 bytes IP => max payload 1200 - 28 - 20 = 1152.
* Packets for an unconnected stream from an unknown address are delivered to
  the stream's firewall hook; HyperDHT uses this to bind the stream to
  whichever address/socket the first packet arrived on.
* Stream ids: the raw stream id announced in the noise payload `udx.id`; the
  peer addresses packets to that id.

## 8. Connect flow (client side, as implemented)

1. FIND_PEER query on `hash(serverPublicKey)`; each reply carrying a peer
   record is a relay node for the server.
2. Send PEER_HANDSHAKE(FROM_CLIENT, noise msg1) to the relay node.
3. Get REPLY with noise msg2 and `peerAddress` (server address as seen by relay).
4. If server firewall == OPEN, or the reply came directly: connect UDX stream to
   server address and start the secret stream.
5. Otherwise holepunch: open a puncher socket, sample NAT, exchange
   PEER_HOLEPUNCH rounds (probe round, then punching round), send 0x00 probes
   to the remote addresses until a probe arrives; then connect the stream on
   that socket.
