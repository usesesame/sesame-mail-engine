import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomBytes, X509Certificate } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { request } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as wait } from 'node:timers/promises'
import { onInterrupt } from './interrupt.mjs'
import { browserJourney } from './browser.mjs'
import { database } from './database.mjs'
import { restoreSettings } from './settings.mjs'
import { checkHost } from './host-policy.mjs'
import { newIdentity, recover } from './snapshot.mjs'
import { capture, download, upload } from './transfer.mjs'
import { storageFixture } from './storage-fixture.mjs'
import { latestReceipt, recordBackup } from './receipts.mjs'

let storage

const work = mkdtempSync(join(tmpdir(), 'mail-host-'))
const domain = 'mail.example.test'
const origin = 'https://' + domain
const address = '172.30.212.2'
const project = 'mail-drill-' + randomBytes(6).toString('hex')
const minimal = { PATH: process.env.PATH, HOME: process.env.HOME }
let stage
function step(name) {
  stage = name
  console.log('Host drill: ' + stage)
}

function run(cmd, args, options = {}) {
  const result = spawnSync(cmd, args, { maxBuffer: 64 * 1024 * 1024, timeout: 150000, env: minimal, ...options })
  if (result.status !== 0) {
    const lines = result.stderr?.toString().split('\n') ?? []
    for (const reason of ['unhealthy', 'dependency failed', 'address already in use', 'not found', 'overlap',
      'permission denied', 'no such image', 'exited', 'no matching manifest', 'requires', 'timed out']) {
      if (lines.some(line => line.toLowerCase().includes(reason))) console.error('Diagnostic:', reason)
    }
    throw new Error(cmd + ' failed')
  }
  return result.stdout
}

function stack(name) {
  const root = join(work, name)
  const id = project + '-' + name
  const files = ['compose.yaml', 'public.yaml', 'edge.yaml']
  const base = ['compose', '-p', id, ...files.flatMap(file => ['-f', file]), '--profile', 'setup', '--profile', 'operator']
  const compose = (...args) => run('docker', [...base, ...args], { cwd: root }).toString().trim()
  let started = false
  function check() {
    for (const file of ['.env', 'secrets/tls.key', 'www/edge.key']) {
      const flags = statSync(join(root, file))
      assert.ok(flags.isFile() && !(flags.mode & 0o007))
    }
    for (const file of ['tls.crt', 'tls.key']) {
      const path = join(root, 'secrets', file)
      chmodSync(path, 0o400)
      run('setfacl', ['-m', 'u:2000:r', path])
    }
    checkHost(JSON.parse(compose('config', '--format', 'json')), id, root)
  }
  function up(...services) {
    started = true
    compose('up', '-d', '--no-build', '--pull', 'never', '--wait', '--wait-timeout', '90', ...services)
  }
  function down() {
    if (!started) return
    compose('down', '--volumes', '--remove-orphans', '-t', '15')
    for (const args of [['ps', '-aq'], ['volume', 'ls', '-q'], ['network', 'ls', '-q']]) {
      assert.equal(run('docker', [...args, '--filter', 'label=com.docker.compose.project=' + id]).length, 0)
    }
    started = false
  }
  function setup() {
    const tool = ['run', '--rm', '-T', '--pull', 'never', '--no-deps']
    compose(...tool, 'migrate')
    compose(...tool, 'operator', 'bootstrap', 'operator@example.invalid')
    run('docker', [...base, 'run', '--rm', '-T', '--pull', 'never', 'mail-provision'], {
      cwd: root, env: { ...minimal, SESAME_MAIL_SETUP_PASSWORD: randomBytes(32).toString('hex') },
    })
    compose('rm', '-sf', 'mail-setup', 'mail-provision')
  }
  function databases() {
    return {
      engine: database(compose('ps', '-q', 'postgres'), 'sesamemail', '5432'),
      accounts: database(compose('ps', '-q', 'accounts-db'), 'accounts', '5432'),
    }
  }
  function queue() {
    return compose('exec', '-T', 'postgres', 'psql', '-XAt', '-v', 'ON_ERROR_STOP=1', '-U', 'sesamemail', '-c',
      "select encode(e.k,'hex'), encode(q.k,'hex') from e full join q on e.k = substring(q.k from 17)")
  }
  const invite = () => new URL(/https?:\/\/\S+/.exec(compose('run', '-T', '--rm', '--pull', 'never',
    '--no-deps', 'operator', 'invite'))[0]).searchParams.get('invite')
  return { root, compose, check, up, down, setup, databases, queue, invite }
}

const candidateTag = project + ':fault'
let candidateImage

function buildFault() {
  const base = process.env.SESAME_MAIL_ENGINE_IMAGE
  assert.match(base, /^[a-z0-9._/-]+:[a-zA-Z0-9._-]+$/)
  const input = 'FROM ' + base + '\nCMD ["--config", "/etc/stalwart/absent.json"]\n'
  run('docker', ['build', '--pull=false', '--network=none', '-t', candidateTag, '-'], { input })
  candidateImage = run('docker', ['image', 'inspect', '-f', '{{.Id}}', candidateTag]).toString().trim()
  assert.match(candidateImage, /^sha256:[0-9a-f]{64}$/)
}

function images(lab) {
  return ['edge', 'accounts', 'mail-engine'].map(service =>
    run('docker', ['inspect', '-f', '{{.Image}}', lab.compose('ps', '-q', service)]).toString().trim())
}

const source = stack('source')
const target = stack('target')
function client(root) {
  const ca = readFileSync(join(root, 'ca.crt'))
  const cert = new X509Certificate(readFileSync(join(root, 'www/edge.crt')))
  const pin = createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
  function call(url, method = 'GET', headers = {}, body) {
    const { hostname, pathname, search } = new URL(url)
    assert.ok(hostname === domain || hostname.endsWith('.' + domain))
    return new Promise((resolve, reject) => {
      const req = request({ hostname: address, servername: hostname, method, path: pathname + search, ca,
        agent: false, headers: { ...headers, host: hostname }, timeout: 15000 }, response => {
        const chunks = []
        response.on('data', chunk => chunks.push(chunk))
        response.on('end', () => resolve({ status: response.statusCode, data: Buffer.concat(chunks).toString() }))
      })
      req.on('error', reject).on('timeout', () => req.destroy())
      req.end(body)
    })
  }
  const apiOrigin = 'https://api.' + domain
  const jmapUrl = 'https://mx1.' + domain
  return {
    apiOrigin, issuer: apiOrigin, mailOrigin: origin, webOrigin: 'https://account.' + domain, jmapUrl,
    browserArgs: ['--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pin,
      '--host-resolver-rules=MAP ' + domain + ' ' + address + ',MAP *.' + domain + ' ' + address + ',MAP * ~NOTFOUND'],
    invite: source.invite,
    async submit(message) {
      const response = await call(message.url(), 'POST', message.headers(), message.postDataBuffer())
      assert.equal(response.status, 200)
      return JSON.parse(response.data)
    },
    async verify() {
      const registration = await call(apiOrigin + '/v1/auth/registration')
      assert.equal(registration.status, 200)
      const info = JSON.parse(registration.data)
      assert.ok(info.requiresInvite && info.emailDeliveryAvailable === false)
      assert.equal((await call(jmapUrl + '/jmap/session')).status, 401)
      assert.equal((await call(apiOrigin + '/v1/internal/mail/mta-hook')).status, 404)
      assert.equal((await call(origin)).status, 200)
      assert.equal((await call(this.webOrigin)).status, 200)
    },
  }
}

async function start(lab) {
  step('starting accounts and the isolated gateway')
  lab.up('accounts', 'edge')
  await client(lab.root).verify()
  step('starting the engine and checking issuer discovery')
  lab.up('mail-engine', 'mail-log-retention')
  lab.compose('exec', '-T', 'mail-engine', 'curl', '--max-time', '6', '-fsS',
    'https://api.' + domain + '/.well-known/openid-configuration')
}

function cleanupLab() {
  storage?.close()
  for (const lab of [target, source]) {
    try { lab.down() } catch { process.exitCode = 1; console.error('Cleanup failed for', project) }
  }
  if (candidateImage) {
    try {
      run('docker', ['image', 'rm', '--no-prune', candidateTag])
    } catch { process.exitCode = 1; console.error('Image cleanup failed for', project) }
  }
  rmSync(work, { recursive: true, force: true })
}

onInterrupt(cleanupLab)
try {
  step('building the hosted fixture')
  run('python3', ['-B', 'tests/sesame/host-fixture.py', source.root], { env: process.env })
  source.check()
  step('building a separate candidate with a missing configuration path')
  buildFault()
  step('creating isolated account and engine storage')
  source.up('accounts-db', 'postgres')
  step('migrating and provisioning')
  source.setup()
  await start(source)
  await browserJourney({ stack: client(source.root), domain, step, restore: restoreHost })
  step('passed')
} catch (error) {
  process.exitCode = 1
  console.error('Failed during', stage, error.name, error.code ?? '')
  for (const found of error.stack?.matchAll(/\/tests\/sesame\/[\w.-]+\.mjs:\d+:\d+/g) ?? []) console.error(found[0])
} finally {
  cleanupLab()
}

async function restoreHost() {
  const originalImages = images(source)
  assert.notEqual(candidateImage, originalImages[2])
  const started = Date.now()
  step('quiescing the source after acceptance')
  const event = source.queue()
  assert.match(event, /^[0-9a-f]{16}\|[0-9a-f]{48}$/)
  assert.ok(parseInt(event.split('|')[1].slice(16, 32), 16) > started / 1000)
  source.compose('stop', 'edge', 'mail-engine', 'mail-log-retention')
  source.compose('stop', 'accounts')
  assert.ok(source.queue() === event)
  step('sealing both dumps, credentials, trust roots, routes and static builds')
  const archive = join(work, 'sealed')
  const owner = join(work, 'owner')
  mkdirSync(owner, { mode: 0o700 })
  const identity = join(owner, 'identity')
  const recipient = newIdentity(identity)
  const original = source.databases()
  const desired = capture(archive, recipient, part =>
    part === 'settings' ? run('tar', ['-C', source.root, '-cf', '-', '.']) : original[part].dump())
  step('uploading sealed components over loopback HTTPS')
  storage = await storageFixture(work)
  const receipt = await upload(storage.writer, archive, desired)
  const history = join(owner, 'receipts')
  mkdirSync(history, { mode: 0o700 })
  step('checking version retention and snapshot age independently')
  await recordBackup(history, storage.observer, receipt)
  rmSync(archive, { recursive: true })
  step('rejecting an engine deployment with broken store configuration')
  const env = join(source.root, '.env')
  writeFileSync(env, readFileSync(env, 'utf8').replace(/^SESAME_MAIL_ENGINE_IMAGE=.*$/m, 'SESAME_MAIL_ENGINE_IMAGE=' + candidateImage))
  source.up('accounts')
  for (const fault of ['missing', 'malformed']) {
    step('checking the ' + fault + ' configuration')
    if (fault === 'malformed') {
      writeFileSync(join(source.root, 'bad.json'), '{}')
      writeFileSync(join(source.root, 'fault.yaml'),
        'services:\n  mail-engine:\n    volumes:\n      - ./bad.json:/etc/stalwart/absent.json:ro\n')
    }
    const overlay = fault === 'malformed' ? ['-f', 'fault.yaml'] : []
    assert.throws(() => source.compose(...overlay, 'up', '-d', '--no-deps', '--no-build', '--pull', 'never',
      '--force-recreate', '--wait', '--wait-timeout', '12', 'mail-engine'), /docker failed/)
    const candidate = source.compose('ps', '-aq', 'mail-engine')
    assert.ok(candidate)
    const failed = run('docker', ['inspect', '-f', '{{.Image}} {{.State.Status}} {{.State.ExitCode}}', candidate])
    const [image, status, code] = failed.toString().trim().split(' ')
    assert.equal(image, candidateImage)
    if (fault === 'missing') {
      assert.equal(status, 'running')
      const health = JSON.parse(run('docker', ['inspect', '-f', '{{json .State.Health}}', candidate]))
      assert.notEqual(health.Status, 'healthy')
      assert.ok(health.Log.length && health.Log.every(probe => probe.ExitCode !== 0))
    } else {
      assert.equal(status, 'exited')
      assert.ok(Number(code) > 0)
    }
    source.compose('stop', 'mail-engine')
    assert.ok(source.queue() === event)
  }
  source.compose('stop', 'accounts')
  assert.ok(source.queue() === event)
  source.down()
  rmSync(source.root, { recursive: true })
  step('recovering into an empty project')
  const saved = latestReceipt(history)
  const copy = join(work, 'download')
  await download(storage.reader, saved, copy)
  const restored = recover(copy, identity, saved.components)
  restoreSettings(target.root, restored.settings)
  target.check()
  target.up('accounts-db', 'postgres')
  const fresh = target.databases()
  for (const part of ['accounts', 'engine']) fresh[part].testRestore(restored[part], original[part])
  assert.ok(target.queue() === event)
  await start(target)
  assert.deepEqual(images(target), originalImages)
  for (let n = 0; n < 90 && target.queue(); n++) await wait(1000)
  assert.equal(target.queue(), '')
  step('original queue drained after ' + Math.ceil((Date.now() - started) / 1000) + ' seconds')
  return () => {
    step('restarting the recovered engine')
    target.compose('restart', 'mail-engine')
    target.up('mail-engine')
    assert.equal(target.queue(), '')
  }
}
