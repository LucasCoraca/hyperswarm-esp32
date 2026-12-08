// Starts a local HyperDHT testnet and an echo server. Prints JSON lines:
//   {"bootstrap":"127.0.0.1:port"} then {"server":"<pubkey hex>"}
// Options via env: NODES (default 10), HOST (default 127.0.0.1), FIREWALLED=1 (server node stays
// firewalled -> holepunch path), SEED (server key seed word), CLIENT_TO=<pubkey> (act as client of a C server)
const path = require('path')
const REF = path.join(__dirname, '..', '..', 'ref', 'node_modules')
const createTestnet = require(path.join(REF, 'hyperdht', 'testnet.js'))
const DHT = require(path.join(REF, 'hyperdht'))
const b4a = require(path.join(REF, 'b4a'))

async function main () {
  const host = process.env.HOST || '127.0.0.1'
  const bootstrapArg = process.env.BOOTSTRAP // join an existing testnet instead
  let bootstrap
  let testnet = null
  if (bootstrapArg) {
    const [h, p] = bootstrapArg.split(':')
    bootstrap = [{ host: h, port: Number(p) }]
  } else {
    testnet = await createTestnet(Number(process.env.NODES || 10), { host, port: Number(process.env.PORT || 0) })
    bootstrap = testnet.bootstrap
    console.log(JSON.stringify({ bootstrap: bootstrap[0].host + ':' + bootstrap[0].port }))
  }
  const opts = { bootstrap }
  if (process.env.FIREWALLED) { opts.quickFirewall = false; opts.ephemeral = true }
  if (process.env.SERVER_HOST) opts.host = process.env.SERVER_HOST
  const node = new DHT(opts)
  await node.fullyBootstrapped()

  if (process.env.CLIENT_TO) {
    const t0 = Date.now()
    const bytes = Number(process.env.BYTES || 64)
    const s = node.connect(b4a.from(process.env.CLIENT_TO, 'hex'))
    s.on('error', (e) => { console.log(JSON.stringify({ result: 'FAIL', error: e.code || e.message })); process.exit(1) })
    s.on('open', () => {
      const tOpen = Date.now()
      console.log(JSON.stringify({ open: tOpen - t0 }))
      const CHUNK = Number(process.env.CHUNK || 16384)
      const buf = Buffer.alloc(bytes)
      for (let i = 0; i < bytes; i++) buf[i] = (i * 13 + 7) & 0xff
      for (let off = 0; off < bytes; off += CHUNK) s.write(buf.subarray(off, Math.min(bytes, off + CHUNK)))
      let got = 0
      let ok = true
      s.on('data', (d) => {
        for (let i = 0; i < d.length; i++) if (d[i] !== (((got + i) * 13 + 7) & 0xff)) ok = false
        got += d.length
        if (got >= bytes) {
          console.log(JSON.stringify({ result: ok ? 'OK' : 'FAIL', connect_ms: tOpen - t0, transfer_ms: Date.now() - tOpen }))
          s.end()
          setTimeout(() => process.exit(ok ? 0 : 1), 200)
        }
      })
    })
    return
  }

  const server = node.createServer((socket) => {
    console.log(JSON.stringify({ connection: b4a.toString(socket.remotePublicKey, 'hex') }))
    socket.on('error', (e) => console.log(JSON.stringify({ socketError: e.message })))
    socket.pipe(socket)
  })
  const keyPair = DHT.keyPair(b4a.alloc(32, process.env.SEED || 'echo'))
  await server.listen(keyPair)
  console.log(JSON.stringify({ server: b4a.toString(keyPair.publicKey, 'hex'), firewalled: node.firewalled }))
  process.on('SIGTERM', async () => { await node.destroy(); if (testnet) await testnet.destroy(); process.exit(0) })
}
main().catch((e) => { console.error(e); process.exit(1) })
