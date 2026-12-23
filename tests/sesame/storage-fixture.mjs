import { execFileSync } from 'node:child_process'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import { join } from 'node:path'

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')
const hmac = (key, text) => createHmac('sha256', key).update(text).digest()

function verifySignatureV4(request, body, { keyId, secret, region }) {
  const match = String(request.headers.authorization ?? '').match(/^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, ?SignedHeaders=([a-z0-9;-]+), ?Signature=([0-9a-f]{64})$/)
  if (!match) return 'no signature'
  const [, credentialKey, date, credentialRegion, signedHeaders, signature] = match
  if (credentialKey !== keyId || credentialRegion !== region) return 'wrong credential scope'
  const signed = signedHeaders.split(';')
  if (!signed.includes('host') || !signed.includes('x-amz-content-sha256') || !signed.includes('x-amz-date')) return 'missing signed headers'
  if (request.headers['x-amz-content-sha256'] !== sha256(body)) return 'body does not match the signed hash'
  const [path, query = ''] = request.url.split('?')
  const canonicalQuery = query === '' ? '' : query.split('&').map((part) => (part.includes('=') ? part : `${part}=`)).sort().join('&')
  const canonicalHeaders = signed.map((name) => `${name}:${String(request.headers[name]).trim().replace(/\s+/g, ' ')}\n`).join('')
  const canonicalRequest = [request.method, path, canonicalQuery, canonicalHeaders, signedHeaders, request.headers['x-amz-content-sha256']].join('\n')
  const scope = `${date}/${region}/s3/aws4_request`
  const stringToSign = ['AWS4-HMAC-SHA256', request.headers['x-amz-date'], scope, sha256(canonicalRequest)].join('\n')
  const key = hmac(hmac(hmac(hmac(`AWS4${secret}`, date), region), 's3'), 'aws4_request')
  return hmac(key, stringToSign).toString('hex') === signature ? null : 'signature mismatch'
}

export async function storageFixture(root) {
  const ca = join(root, 'store.crt')
  const key = join(root, 'store.key')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', key, '-out', ca], { stdio: 'ignore' })
  const requests = []
  const objects = new Map()
  const faults = {}
  const server = createServer({ cert: readFileSync(ca), key: readFileSync(key) }, async (request, res) => {
    const fail = code => res.writeHead(code).end()
    const [path, query] = request.url.split('?')
    const file = path.match(/^\/fixture\/mail-test\/[a-f0-9]{64}\/(accounts\.age|engine\.age|settings\.age|complete\.json)$/)?.[1]
    if (!file || request.url.split('?').length > 2) return fail(400)
    const selection = query?.match(/^(retention=&)?versionId=([a-f0-9]{32})$/)
    const action = request.method === 'PUT' && query === undefined ? 'put'
      : request.method === 'HEAD' && selection && !selection[1] ? 'head'
      : request.method === 'GET' && selection ? selection[1] ? 'retention' : 'get'
      : null
    if (!action) return fail(400)
    const chunks = []
    try {
      for await (const chunk of request) chunks.push(chunk)
    } catch { return res.destroy() }
    const data = Buffer.concat(chunks)
    const role = action === 'put' ? writer : action === 'get' ? reader : observer
    if (verifySignatureV4(request, data, role)) return fail(403)
    requests.push({ file, action })
    if (faults.reject === file) return fail(503)
    if (action === 'put') {
      const id = randomBytes(16).toString('hex')
      const until = new Date(Date.now() + 90 * 86400000).toISOString()
      const retention = '<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>' + until + '</RetainUntilDate></Retention>'
      objects.set(id, { path, data, retention })
      if (faults.disconnect === file) return res.destroy()
      return res.writeHead(200, { 'x-amz-version-id': faults.unversioned ? 'null' : id, 'content-length': 0 }).end()
    }
    const id = selection[2]
    const stored = objects.get(id)
    if (stored?.path !== path) return fail(404)
    if (action === 'retention') {
      return res.writeHead(200, { 'content-length': Buffer.byteLength(stored.retention) }).end(stored.retention)
    }
    res.writeHead(200, { 'x-amz-version-id': faults.wrongVersion ? 'wrong' : id, 'content-length': stored.data.length })
    res.end(action === 'head' ? undefined : stored.data)
  })
  rmSync(key)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const role = () => ({ keyId: randomBytes(16).toString('hex'), secret: randomBytes(32).toString('hex'),
    region: 'eu-test-1', ca, port: server.address().port })
  const writer = role()
  const observer = role()
  const reader = role()
  return { writer, observer, reader, objects, requests, faults, close: () => { server.close() } }
}
