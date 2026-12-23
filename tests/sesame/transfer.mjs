import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { backup } from './snapshot.mjs'

const parts = ['accounts', 'engine', 'settings']
const files = [...parts, 'complete']
const digest = data => createHash('sha256').update(data).digest('hex')
const filename = name => name === 'complete' ? 'complete.json' : name + '.age'
const maxBytes = 64 * 1024 * 1024
const day = 86400000
const version = value => typeof value === 'string' && value !== 'null' && /^[a-zA-Z0-9_-]{1,256}$/.test(value)

function requireState(ok, state = 'invalid') {
  if (!ok) throw new Error(state)
}

function fields(data, keys) {
  requireState(data && typeof data === 'object' && Object.keys(data).length === keys.length &&
    keys.every(k => Object.hasOwn(data, k)))
}

export function capture(spool, recipient, exportPart) {
  const capturedAt = Date.now()
  return { environment: 'mail-test', capturedAt, components: backup(spool, recipient, exportPart) }
}

function marker({ environment, capturedAt, components }) {
  requireState(environment === 'mail-test' && Number.isSafeInteger(capturedAt) && capturedAt > 0)
  fields(components, parts)
  const hashes = {}
  for (const name of parts) {
    requireState(typeof components[name] === 'string' && /^[a-f0-9]{64}$/.test(components[name]))
    hashes[name] = components[name]
  }
  return Buffer.from(JSON.stringify({ environment, capturedAt, components: hashes }))
}

export function validateReceipt(receipt) {
  fields(receipt, ['environment', 'capturedAt', 'components', 'setId', 'versions'])
  requireState(digest(marker(receipt)) === receipt.setId)
  fields(receipt.versions, files)
  for (const entry of Object.values(receipt.versions)) {
    fields(entry, ['id', 'size'])
    requireState(version(entry.id) && Number.isSafeInteger(entry.size) && entry.size > 0 && entry.size <= maxBytes)
  }
  requireState(receipt.versions.complete.size === marker(receipt).length)
}

async function object(client, setId, name, action, entry, uploadPath, hash) {
  const { port, keyId, secret, ca } = client
  requireState(Number.isInteger(port) && port > 0 && port <= 65535)
  requireState(typeof keyId === 'string' && /^[a-f0-9]{32}$/.test(keyId))
  requireState(typeof secret === 'string' && /^[a-f0-9]{64}$/.test(secret))
  const query = entry ? '?' + (action === 'retention' ? 'retention=&' : '') + 'versionId=' + entry.id : ''
  const url = 'https://127.0.0.1:' + port + '/fixture/mail-test/' + setId + '/' + filename(name) + query
  const args = ['--disable', '--silent', '--noproxy', '*', '--proto', '=https', '--cacert', ca, '--max-time', '15',
    '--max-filesize', String(action === 'retention' ? 4096 : maxBytes), '--config', '-', '--url', url,
    '--write-out', '\\n%{http_code}|%header{x-amz-version-id}|%header{content-length}']
  if (action === 'put') args.push('--upload-file', uploadPath, '--output', '/dev/null')
  if (action === 'head') args.push('--head', '--output', '/dev/null')
  const config = ['user = "' + keyId + ':' + secret + '"', 'aws-sigv4 = "aws:amz:eu-test-1:s3"',
    'header = "x-amz-content-sha256: ' + (hash ?? digest('')) + '"', 'header = "Expect:"', ''].join('\n')
  const result = await new Promise((resolve, reject) => {
    const child = execFile('curl', args, { env: { PATH: process.env.PATH }, encoding: 'buffer', maxBuffer: maxBytes + 1024 },
      (err, stdout) => err ? reject(new Error('unavailable')) : resolve(stdout))
    child.stdin.on('error', () => {})
    child.stdin.end(config)
  })
  const split = result.lastIndexOf(10)
  const [code, id, length] = result.subarray(split + 1).toString().split('|')
  requireState(code === '200', code === '404' ? 'missing' : 'unavailable')
  if (action === 'retention') return result.subarray(0, split).toString()
  requireState(version(id))
  if (action === 'put') return id
  requireState(id === entry.id && length === String(entry.size))
  return result.subarray(0, split)
}

export async function upload(writer, spool, desired) {
  fields(desired, ['environment', 'capturedAt', 'components'])
  const bytes = marker(desired)
  const setId = digest(bytes)
  const versions = {}
  const temp = mkdtempSync(join(tmpdir(), 'mail-marker-'))
  try {
    for (const name of files) {
      const last = name === 'complete'
      const path = join(temp, filename(name))
      const data = last ? bytes : readFileSync(join(spool, filename(name)))
      const hash = last ? setId : desired.components[name]
      requireState(data.length <= maxBytes && digest(data) === hash)
      if (!last) requireState(data.subarray(0, 21).toString() === 'age-encryption.org/v1')
      writeFileSync(path, data, { flag: 'wx', mode: 0o600 })
      const id = await object(writer, setId, name, 'put', null, path, hash)
      versions[name] = { id, size: data.length }
    }
    return { ...desired, setId, versions }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}

function retention(xml, requiredUntil) {
  const match = xml.trim().match(/^(?:<\?xml[^>]*\?>\s*)?<Retention(?: xmlns="http:\/\/s3\.amazonaws\.com\/doc\/2006-03-01\/")?>\s*<Mode>([A-Z]+)<\/Mode>\s*<RetainUntilDate>(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z)<\/RetainUntilDate>\s*<\/Retention>$/)
  requireState(match, 'unavailable')
  const until = Date.parse(match[2])
  requireState(Number.isFinite(until) && new Date(until).toISOString().slice(0, 19) === match[2].slice(0, 19), 'unavailable')
  requireState(match[1] === 'COMPLIANCE' && until >= requiredUntil, 'unprotected')
}

export async function checkBackup(observer, receipt, now = Date.now()) {
  try {
    validateReceipt(receipt)
    const age = now - receipt.capturedAt
    requireState(Number.isSafeInteger(now) && age >= 0)
    const ageSeconds = Math.floor(age / 1000)
    if (age > 26 * 3600000) return { state: 'stale', ageSeconds }
    const requiredUntil = Math.max(receipt.capturedAt + 89 * day, now + 88 * day)
    for (const name of files) {
      const entry = receipt.versions[name]
      await object(observer, receipt.setId, name, 'head', entry)
      retention(await object(observer, receipt.setId, name, 'retention', entry), requiredUntil)
    }
    return { state: 'ok', ageSeconds }
  } catch (error) {
    return { state: ['missing', 'unavailable', 'unprotected'].includes(error.message) ? error.message : 'invalid' }
  }
}

export async function download(reader, receipt, target) {
  validateReceipt(receipt)
  requireState(!existsSync(target))
  const temp = mkdtempSync(target + '.partial-')
  try {
    for (const name of ['complete', ...parts]) {
      const data = await object(reader, receipt.setId, name, 'get', receipt.versions[name])
      requireState(data.length === receipt.versions[name].size)
      if (name === 'complete') requireState(data.equals(marker(receipt)))
      else {
        requireState(digest(data) === receipt.components[name])
        writeFileSync(join(temp, filename(name)), data, { mode: 0o600, flag: 'wx' })
      }
    }
    renameSync(temp, target)
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}
