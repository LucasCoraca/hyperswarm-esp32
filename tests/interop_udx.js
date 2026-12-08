// Bulk transfer both ways between C UDX and udx-native, optional loss.
const { spawn } = require('child_process')
const path = require('path')
const UDX = require(path.join(__dirname, '..', 'ref', 'node_modules', 'udx-native'))
const BIN = path.join(__dirname, '..', 'build', 'test_udx')
const BYTES = Number(process.argv[2] || 2000000)
const DROP = Number(process.argv[3] || 0)
const pat = (i) => (i * 7 + 3) & 0xff

async function main () {
  const udx = new UDX()
  const sock = udx.createSocket()
  sock.bind(0, '127.0.0.1')
  const cport = 40000 + Math.floor(Math.random() * 10000)
  const stream = udx.createStream(1)
  stream.connect(sock, 2, cport, '127.0.0.1')
  let received = 0
  let ok = true
  stream.on('message', (m) => console.log('js got message', m.toString()))
  stream.on('data', (d) => {
    for (let i = 0; i < d.length; i++) if (d[i] !== pat(received + i)) { ok = false }
    received += d.length
  })
  const start = Date.now()
  const ended = new Promise((resolve) => stream.on('end', resolve))
  const closed = new Promise((resolve) => stream.on('close', resolve))
  stream.on('error', (e) => console.log('js stream error', e.message))
  const child = spawn(BIN, [String(cport), String(sock.address().port), '2', '1', String(BYTES), String(DROP)], { stdio: ['ignore', 'pipe', 'inherit'] })
  child.stdout.on('data', (d) => process.stdout.write('[c] ' + d))
  stream.send(Buffer.from('msg-from-js'))
  const buf = Buffer.alloc(BYTES)
  for (let i = 0; i < BYTES; i++) buf[i] = pat(i)
  for (let i = 0; i < BYTES; i += 65536) stream.write(buf.subarray(i, i + 65536))
  stream.end()
  stream.resume()
  await ended
  await closed
  const code = await new Promise((resolve) => child.on('exit', resolve))
  const secs = (Date.now() - start) / 1000
  console.log(`js received ${received}/${BYTES} pattern ${ok ? 'ok' : 'BAD'} in ${secs.toFixed(2)}s, c exit ${code}`)
  await sock.close()
  if (!ok || received !== BYTES || code !== 0) process.exit(1)
}
main()
