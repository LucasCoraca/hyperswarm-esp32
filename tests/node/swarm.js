// Hyperswarm (reference implementation) peer for interop tests: joins TOPIC (a word, hashed
// like hs_cli does) as client+server, says hello on every connection, sends a tick every 5 s
// on every connection and prints the same SWARM_* lines as `hs_cli swarm`.
//   BOOTSTRAP=host:port TOPIC=word SECONDS=n [SEED=word] [LAN=0] node swarm.js
const path = require('path')
const REF = path.join(__dirname, '..', '..', 'ref', 'node_modules')
process.env.NODE_PATH = REF // for js/hs-lan.js
require('module').Module._initPaths()
const Hyperswarm = require(path.join(REF, 'hyperswarm'))
const DHT = require(path.join(REF, 'hyperdht'))
const sodium = require(path.join(REF, 'sodium-universal'))
const b4a = require(path.join(REF, 'b4a'))
const LanDiscovery = require('../../js/hs-lan.js')

function hash (s) {
  const out = b4a.alloc(32)
  sodium.crypto_generichash(out, b4a.from(s))
  return out
}

async function main () {
  const [h, p] = process.env.BOOTSTRAP.split(':')
  const keyPair = process.env.SEED ? DHT.keyPair(hash(process.env.SEED)) : DHT.keyPair()
  const swarm = new Hyperswarm({ keyPair, bootstrap: [{ host: h, port: Number(p) }] })
  const me = b4a.toString(keyPair.publicKey, 'hex')
  const t0 = Date.now()
  const secs = () => Math.floor((Date.now() - t0) / 1000)
  console.log('SWARM_KEY ' + me)
  const seen = new Set()
  const lastRx = new Map()
  swarm.on('connection', (conn, info) => {
    const remote = b4a.toString(conn.remotePublicKey, 'hex')
    const rs = conn.rawStream
    const via = rs ? `${rs.remoteHost}:${rs.remotePort}` : '?'
    console.log(`SWARM_CONNECTION ${remote} initiator=${conn.isInitiator ? 1 : 0} peers=${swarm.connections.size}`)
    console.log(`SWARM_OPEN ${remote} via=${via} initiator=${conn.isInitiator ? 1 : 0} t=${secs()}`)
    conn.on('error', (e) => console.log(`SWARM_CLOSE ${remote} ${e.code || e.message}`))
    conn.write('hello from ' + me + '\n')
    conn.on('data', (d) => {
      lastRx.set(remote, Date.now())
      const s = d.toString()
      if (s === 'tick\n') return
      console.log(`SWARM_DATA ${remote} ${s.trim()}`)
      seen.add(remote)
    })
  })
  const topic = hash(process.env.TOPIC)
  const lan = process.env.LAN === '0' ? null : new LanDiscovery(swarm)
  if (lan) lan.join(topic, { server: true, client: true }).catch(() => {})
  const discovery = swarm.join(topic, { server: true, client: true })
  discovery.flushed().catch(() => {})
  setInterval(() => discovery.refresh().catch(() => {}), Number(process.env.REFRESH_MS || 5000)).unref()
  setInterval(() => {
    let line = ''
    for (const conn of swarm.connections) {
      conn.write('tick\n')
      const remote = b4a.toString(conn.remotePublicKey, 'hex')
      const last = lastRx.get(remote)
      line += ` ${remote.slice(0, 8)}:${last ? Math.floor((Date.now() - last) / 1000) : -1}`
    }
    const st = lan ? lan.stats : { beacons: 0, connects: 0 }
    console.log(`SWARM_STATUS t=${secs()} open=${swarm.connections.size} lan_rx=${st.beacons} lan_connects=${st.connects} dht_nodes=${swarm.dht.toArray().length}${line}`)
  }, 5000).unref()
  setTimeout(async () => {
    console.log(`SWARM_SUMMARY open=${swarm.connections.size} hellos=${seen.size}`)
    if (lan) lan.destroy()
    await swarm.destroy()
    process.exit(0)
  }, Number(process.env.SECONDS || 20) * 1000)
}
main().catch((e) => { console.error(e); process.exit(1) })
