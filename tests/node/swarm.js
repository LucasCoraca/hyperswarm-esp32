// Hyperswarm (reference implementation) peer for interop tests: joins TOPIC (a word, hashed
// like hs_cli does) as client+server, says hello on every connection, prints a summary.
//   BOOTSTRAP=host:port TOPIC=word SECONDS=n [SEED=word] node swarm.js
const path = require('path')
const REF = path.join(__dirname, '..', '..', 'ref', 'node_modules')
const Hyperswarm = require(path.join(REF, 'hyperswarm'))
const DHT = require(path.join(REF, 'hyperdht'))
const sodium = require(path.join(REF, 'sodium-universal'))
const b4a = require(path.join(REF, 'b4a'))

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
  console.log('SWARM_KEY ' + me)
  const seen = new Set()
  swarm.on('connection', (conn, info) => {
    const remote = b4a.toString(conn.remotePublicKey, 'hex')
    console.log(`SWARM_CONNECTION ${remote} initiator=${conn.isInitiator ? 1 : 0} peers=${swarm.connections.size}`)
    conn.on('error', (e) => console.log(`SWARM_CLOSE ${remote} ${e.message}`))
    conn.write('hello from ' + me + '\n')
    conn.on('data', (d) => {
      console.log(`SWARM_DATA ${remote} ${d.toString().trim()}`)
      seen.add(remote)
    })
  })
  const discovery = swarm.join(hash(process.env.TOPIC), { server: true, client: true })
  await discovery.flushed()
  setInterval(() => discovery.refresh().catch(() => {}), Number(process.env.REFRESH_MS || 5000)).unref()
  setTimeout(async () => {
    console.log(`SWARM_SUMMARY open=${swarm.connections.size} hellos=${seen.size}`)
    await swarm.destroy()
    process.exit(0)
  }, Number(process.env.SECONDS || 20) * 1000)
}
main().catch((e) => { console.error(e); process.exit(1) })
