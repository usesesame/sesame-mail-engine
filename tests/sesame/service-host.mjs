import net from 'node:net'
import tls from 'node:tls'

export function startServiceHost({ port, accepts, trusted, untrusted }) {
  const contexts = { trusted: tls.createSecureContext(trusted), untrusted: tls.createSecureContext(untrusted) }
  const host = {
    messages: [],
    handshakes: [],
    plaintextEnvelopes: 0,
    useUntrusted: () => { context = contexts.untrusted },
    close: () => server.close(),
  }
  let context = contexts.trusted

  function converse(socket, encrypted) {
    let buffer = ''
    let from = ''
    let to = []
    let collecting = false
    const read = (chunk) => {
      buffer += chunk.toString('latin1')
      for (;;) {
        const end = buffer.indexOf(collecting ? '\r\n.\r\n' : '\r\n')
        if (end < 0) return
        const text = buffer.slice(0, end)
        buffer = buffer.slice(end + (collecting ? 5 : 2))
        if (collecting) {
          host.messages.push({ from, to, encrypted, raw: text.replace(/\r\n\.\./g, '\r\n.') })
          collecting = false
          to = []
          socket.write('250 2.0.0 accepted\r\n')
          continue
        }
        const verb = text.split(' ', 1)[0].toUpperCase()
        const address = /<([^>]*)>/.exec(text)?.[1] ?? ''
        if (verb === 'EHLO') socket.write(encrypted ? '250-service\r\n250 8BITMIME\r\n' : '250-service\r\n250-8BITMIME\r\n250 STARTTLS\r\n')
        else if (verb === 'STARTTLS') {
          socket.off('data', read)
          socket.write('220 ready\r\n')
          secure(socket)
          return
        } else if (verb === 'MAIL' || verb === 'RCPT') {
          if (!encrypted) host.plaintextEnvelopes += 1
          if (verb === 'MAIL') from = address
          const accepted = verb === 'MAIL' || accepts.includes(address)
          if (verb === 'RCPT' && accepted) to.push(address)
          socket.write(accepted ? '250 ok\r\n' : '550 5.1.1 unknown\r\n')
        } else if (verb === 'DATA') {
          collecting = true
          socket.write('354 go ahead\r\n')
        } else if (verb === 'QUIT') socket.end('221 bye\r\n')
        else socket.write('250 ok\r\n')
      }
    }
    socket.on('data', read)
  }

  function secure(socket) {
    const encrypted = new tls.TLSSocket(socket, { isServer: true, secureContext: context })
    let settled = false
    const settle = (result) => {
      if (!settled) host.handshakes.push(result)
      settled = true
    }
    encrypted.on('error', () => settle('refused'))
    encrypted.on('close', () => settle('refused'))
    encrypted.once('data', (chunk) => {
      settle('trusted')
      converse(encrypted, true)
      encrypted.emit('data', chunk)
    })
  }

  const server = net.createServer((socket) => {
    socket.on('error', () => {})
    socket.write('220 service\r\n')
    converse(socket, false)
  })
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => resolve(host))
  })
}
