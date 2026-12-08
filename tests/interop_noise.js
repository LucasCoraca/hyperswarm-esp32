// Runs the C noise/secret-stream driver against the reference JS implementation,
// once with C as initiator and once as responder.
const { spawn } = require('child_process')
const path = require('path')
const readline = require('readline')
const REF = path.join(__dirname, '..', 'ref', 'node_modules')
const Noise = require(path.join(REF, 'noise-handshake'))
const curve = require(path.join(REF, 'noise-curve-ed'))
const NoiseSecretStream = require(path.join(REF, '@hyperswarm/secret-stream'))
const { NS } = require(path.join(REF, 'hyperdht/lib/constants'))
const sodium = require(path.join(REF, 'sodium-universal'))

const BIN = process.argv[2] || path.join(__dirname, '..', 'build', 'test_noise_ss')

function hex(b) { return Buffer.from(b).toString('hex') }

async function run(cIsInitiator) {
  const child = spawn(BIN, [cIsInitiator ? 'init' : 'resp'], { stdio: ['pipe', 'pipe', 'inherit'] })
  const rl = readline.createInterface({ input: child.stdout })
  const lines = []
  let waiter = null
  rl.on('line', (l) => { lines.push(l); if (waiter) { const w = waiter; waiter = null; w() } })
  async function next(tag) {
    while (!lines.length) await new Promise((r) => { waiter = r })
    const l = lines.shift()
    const [t, v] = l.split(' ', 2)
    if (t !== tag) throw new Error('expected ' + tag + ' got ' + l)
    return v === undefined ? '' : v
  }
  const send = (tag, b) => child.stdin.write(tag + ' ' + hex(b) + '\n')

  const kp = { publicKey: Buffer.alloc(32), secretKey: Buffer.alloc(64) }
  sodium.crypto_sign_seed_keypair(kp.publicKey, kp.secretKey, Buffer.alloc(32, 9))
  const cpk = Buffer.from(await next('PK'), 'hex')

  let hs
  if (cIsInitiator) {
    send('RPK', kp.publicKey)
    hs = new Noise('IK', false, kp, { curve })
    hs.initialise(NS.PEER_HANDSHAKE)
    const p = hs.recv(Buffer.from(await next('MSG1'), 'hex'))
    if (p.toString() !== 'hello-from-c') throw new Error('bad payload ' + p)
    if (!Buffer.from(hs.rs).equals(cpk)) throw new Error('bad remote static')
    send('MSG2', hs.send(Buffer.from('reply-from-js')))
    const cp = Buffer.from(await next('PAYLOAD'), 'hex').toString()
    if (cp !== 'reply-from-js') throw new Error('C got bad payload ' + cp)
  } else {
    hs = new Noise('IK', true, kp, { curve })
    hs.initialise(NS.PEER_HANDSHAKE, cpk)
    send('MSG1', hs.send(Buffer.from('hello-from-js')))
    const cp = Buffer.from(await next('PAYLOAD'), 'hex').toString()
    if (cp !== 'hello-from-js') throw new Error('C got bad payload ' + cp)
    const p = hs.recv(Buffer.from(await next('MSG2'), 'hex'))
    if (p.toString() !== 'reply-from-c') throw new Error('bad payload ' + p)
  }
  const ctx = await next('TX'); const crx = await next('RX'); const chash = await next('HASH')
  if (ctx !== hex(hs.rx) || crx !== hex(hs.tx) || chash !== hex(hs.hash)) throw new Error('key mismatch')
  const hp = Buffer.alloc(32)
  sodium.crypto_generichash(hp, NS.PEER_HOLEPUNCH, Buffer.from(hs.hash))
  if ((await next('HPSECRET')) !== hex(hp)) throw new Error('holepunch secret mismatch')

  const s = new NoiseSecretStream(!cIsInitiator, null, {
    handshake: { tx: Buffer.from(hs.tx), rx: Buffer.from(hs.rx), hash: Buffer.from(hs.hash), publicKey: kp.publicKey, remotePublicKey: cpk }
  })
  const out = []
  s.rawStream.on('data', (d) => out.push(d))
  const got = new Promise((resolve) => s.on('data', (d) => resolve(d.toString())))
  s.write(Buffer.from('pong-from-js'))
  s.rawStream.write(Buffer.from(await next('SSOUT'), 'hex'))
  const msg = await got
  if (msg !== 'ping-from-c') throw new Error('JS got ' + msg)
  await new Promise((r) => setTimeout(r, 50))
  send('SSIN', Buffer.concat(out))
  const cgot = await next('GOT')
  if (cgot !== 'pong-from-js') throw new Error('C got ' + cgot)

  const box = Buffer.from(await next('BOX'), 'hex')
  const m = new Promise((resolve) => s.on('message', (d) => resolve(d.toString())))
  s._onmessage(box)
  if ((await m) !== 'udp-msg') throw new Error('bad box')
  send('BOXIN', s._boxMessage(Buffer.from('js-udp')))
  const ub = await next('UNBOX')
  if (ub !== 'js-udp') throw new Error('bad unbox ' + ub)
  await next('DONE')
  s.destroy()
  console.log('ok: C as ' + (cIsInitiator ? 'initiator' : 'responder'))
}

run(true).then(() => run(false)).catch((e) => { console.error('FAIL', e); process.exit(1) })
