// LAN discovery for Hyperswarm (Node), compatible with the beacons of hs_swarm (C / ESP32).
//
// Every joined topic is beaconed by UDP broadcast on the local network. A peer that knows the
// topic recognises the beacon, recovers the sender's public key and DHT port, and connects to
// it directly with HyperDHT's normal Noise handshake (sent straight to that node, no relay).
// This works with no Internet access at all; with Internet access it just makes local
// connections faster. Format (72 bytes):
//   "HSLB" | version 1 | flags | nonce[16] | tag[16] | pk_enc[32] | dht_port (u16 LE)
//   tag    = BLAKE2b-128(key = topic, "hs-lan-tag" || nonce)
//   pk_enc = public_key XOR BLAKE2b-256(key = topic, "hs-lan-key" || nonce)
//
//   const lan = new LanDiscovery(swarm)
//   swarm.join(topic, { server: true, client: true }); lan.join(topic, { server: true, client: true })
//
// Note: connecting uses Hyperswarm's internal _upsertPeer/_connect (hyperswarm 4.x).
const dgram = require('dgram')
const sodium = require('sodium-universal')
const b4a = require('b4a')

const PORT = 49738
const INTERVAL = 5000
const TTL = 20000
const F_SERVER = 1
const F_CLIENT = 2
const F_ASK = 4

function derive (topic, label, nonce, len) {
  const out = b4a.alloc(len)
  sodium.crypto_generichash(out, b4a.concat([b4a.from(label), nonce]), topic)
  return out
}

class LanDiscovery {
  constructor (swarm, opts = {}) {
    this.swarm = swarm
    this.port = opts.port || PORT
    this.topics = new Map() // topic hex -> { topic, hex, server, client }
    this.peers = new Map() // public key hex -> { publicKey, host, port, firstSeen, lastSeen, server: Set, client: Set }
    this.stats = { beacons: 0, connects: 0 }
    this._lastAnswer = 0
    this._destroyed = false
    this.socket = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    this.socket.on('message', (m, rinfo) => this._onmessage(m, rinfo))
    this.socket.on('error', () => {})
    this._ready = new Promise((resolve) => {
      this.socket.bind(this.port, () => {
        this.socket.setBroadcast(true)
        resolve()
      })
    })
    this._timer = setInterval(() => this._tick(), INTERVAL + Math.floor(Math.random() * 1000))
  }

  async join (topic, { server = true, client = true } = {}) {
    const hex = b4a.toString(topic, 'hex')
    const t = { topic, hex, server, client }
    this.topics.set(hex, t)
    await this._ready
    await this.swarm.dht.ready()
    this._send(t, true)
  }

  leave (topic) {
    const hex = b4a.toString(topic, 'hex')
    this.topics.delete(hex)
    for (const p of this.peers.values()) {
      p.server.delete(hex)
      p.client.delete(hex)
    }
  }

  destroy () {
    if (this._destroyed) return
    this._destroyed = true
    clearInterval(this._timer)
    this.socket.close()
  }

  _send (t, ask) {
    if (this._destroyed || !this.swarm.dht.port) return
    const m = b4a.alloc(72)
    m.write('HSLB', 0, 'latin1')
    m[4] = 1
    m[5] = (t.server ? F_SERVER : 0) | (t.client ? F_CLIENT : 0) | (ask ? F_ASK : 0)
    const nonce = m.subarray(6, 22)
    sodium.randombytes_buf(nonce)
    derive(t.topic, 'hs-lan-tag', nonce, 16).copy(m, 22)
    const pad = derive(t.topic, 'hs-lan-key', nonce, 32)
    const pk = this.swarm.keyPair.publicKey
    for (let i = 0; i < 32; i++) m[38 + i] = pk[i] ^ pad[i]
    m.writeUInt16LE(this.swarm.dht.port, 70)
    this.socket.send(m, this.port, '255.255.255.255', () => {})
  }

  _onmessage (m, rinfo) {
    if (m.length !== 72 || m.toString('latin1', 0, 4) !== 'HSLB' || m[4] !== 1) return
    const nonce = m.subarray(6, 22)
    for (const t of this.topics.values()) {
      if (!b4a.equals(derive(t.topic, 'hs-lan-tag', nonce, 16), m.subarray(22, 38))) continue
      const pad = derive(t.topic, 'hs-lan-key', nonce, 32)
      const publicKey = b4a.alloc(32)
      for (let i = 0; i < 32; i++) publicKey[i] = m[38 + i] ^ pad[i]
      if (b4a.equals(publicKey, this.swarm.keyPair.publicKey)) return // our own broadcast
      this.stats.beacons++
      const key = b4a.toString(publicKey, 'hex')
      const now = Date.now()
      let p = this.peers.get(key)
      if (!p) {
        p = { publicKey, firstSeen: now, server: new Set(), client: new Set() }
        this.peers.set(key, p)
      }
      p.host = rinfo.address
      p.port = m.readUInt16LE(70)
      p.lastSeen = now
      const flags = m[5]
      if (flags & F_SERVER) p.server.add(t.hex)
      else p.server.delete(t.hex)
      if (flags & F_CLIENT) p.client.add(t.hex)
      else p.client.delete(t.hex)
      if ((flags & F_ASK) && now - this._lastAnswer >= 1000) {
        this._lastAnswer = now
        this._send(t, false)
      }
      this._consider(t, p)
      return
    }
  }

  _consider (t, p) {
    if (!t.client || !p.server.has(t.hex)) return
    if (this.swarm._allConnections.has(p.publicKey)) return
    // both sides would connect: the greater key goes first (same rule as hs_swarm)
    const both = t.server && p.client.has(t.hex)
    if (both && b4a.compare(this.swarm.keyPair.publicKey, p.publicKey) < 0 &&
        Date.now() - p.firstSeen < 2 * INTERVAL + 2000) return
    const info = this.swarm._upsertPeer(p.publicKey, [{ host: p.host, port: p.port }])
    if (!info) return
    this.stats.connects++
    this.swarm._connect(info, false)
  }

  _tick () {
    const now = Date.now()
    for (const [k, p] of this.peers) {
      if (now - p.lastSeen > TTL) this.peers.delete(k)
    }
    for (const t of this.topics.values()) {
      this._send(t, false)
      for (const p of this.peers.values()) this._consider(t, p)
    }
  }
}

module.exports = LanDiscovery
