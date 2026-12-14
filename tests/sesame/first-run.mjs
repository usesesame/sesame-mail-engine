import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  browser,
  chooseUsername,
  createAccount,
  createUsernameAccount,
  createPgpKey,
  decryptWith,
  downloadBlob,
  encryptTo,
  expect,
  jmap,
  jmapSession,
  mailApi,
  mailboxes,
  proveWork,
  send,
  signInToMail,
  waitForEmail,
} from './journey.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const engineRoot = resolve(here, '../..')
const serverDir = resolve(process.env.SESAME_SERVER_DIR ?? '')
assert.ok(process.env.SESAME_SERVER_DIR, 'SESAME_SERVER_DIR must name a sesame-server checkout')

const project = 'sesame-mail-first-run-test'
const serverDatabase = `${project}-server-db`
const postgresImage = 'postgres:18-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58'
const ports = { serverDatabase: 55472, api: 58787, catcher: 2527, proxy: 55431 }
const domain = 'mail.example.test'
const origins = {
  api: `http://localhost:${ports.api}`,
  web: 'http://localhost:54175',
  admin: 'http://localhost:54174',
  mail: 'http://localhost:55180',
  other: 'http://localhost:55181',
}
const work = mkdtempSync(join(tmpdir(), 'sesame-mail-first-run-'))
const caught = []
const proxied = []
const lookupHosts = ['openphish.com:443', 'data.phishtank.com:443', 'disposable.github.io:443', 'gist.githubusercontent.com:443']
const cleanups = []
let currentStep = 'starting'

function secret(bytes = 32, encoding = 'base64url') {
  return randomBytes(bytes).toString(encoding)
}

function step(label) {
  currentStep = label
  console.log(`first run: ${label}`)
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', ...options })
  assert.equal(result.status, 0, `${command} ${args.join(' ')} exited ${result.status}\n${result.stdout}\n${result.stderr}`)
  return result.stdout
}

function runWhileServing(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, options)
    child.on('error', reject)
    child.on('exit', (status) => (status === 0 ? resolve() : reject(new Error(`${command} ${args.join(' ')} exited ${status}`))))
  })
}

async function until(label, seconds, probe) {
  const deadline = Date.now() + seconds * 1000
  let last
  for (;;) {
    try {
      const value = await probe()
      if (value) return value
    } catch (error) {
      last = error
    }
    if (Date.now() > deadline) throw new Error(`${label} did not happen in ${seconds}s${last ? `: ${last.message}` : ''}`)
    await new Promise((resolve) => setTimeout(resolve, 500))
  }
}

function startCatcher() {
  const server = net.createServer((socket) => {
    let buffer = ''
    let from = ''
    let to = []
    let collecting = false
    socket.on('error', () => {})
    socket.write('220 catcher\r\n')
    socket.on('data', (chunk) => {
      buffer += chunk.toString('latin1')
      for (;;) {
        if (collecting) {
          const end = buffer.indexOf('\r\n.\r\n')
          if (end < 0) return
          caught.push({ from, to, raw: buffer.slice(0, end).replace(/\r\n\.\./g, '\r\n.') })
          buffer = buffer.slice(end + 5)
          collecting = false
          to = []
          socket.write('250 2.0.0 caught\r\n')
          continue
        }
        const lineEnd = buffer.indexOf('\r\n')
        if (lineEnd < 0) return
        const line = buffer.slice(0, lineEnd)
        buffer = buffer.slice(lineEnd + 2)
        const verb = line.split(' ', 1)[0].toUpperCase()
        if (verb === 'EHLO') socket.write('250-catcher\r\n250 8BITMIME\r\n')
        else if (verb === 'MAIL') {
          from = /<([^>]*)>/.exec(line)?.[1] ?? ''
          socket.write('250 ok\r\n')
        } else if (verb === 'RCPT') {
          to.push(/<([^>]*)>/.exec(line)?.[1] ?? '')
          socket.write('250 ok\r\n')
        } else if (verb === 'DATA') {
          collecting = true
          socket.write('354 go ahead\r\n')
        } else if (verb === 'QUIT') socket.end('221 bye\r\n')
        else socket.write('250 ok\r\n')
      }
    })
  })
  server.listen(ports.catcher, '127.0.0.1')
  cleanups.push(() => server.close())
}

async function smtpConversation(port, lines) {
  const socket = net.connect(port, '127.0.0.1')
  socket.setEncoding('latin1')
  let buffer = ''
  const waiting = []
  socket.on('data', (chunk) => {
    buffer += chunk
    for (;;) {
      const match = /^(\d{3}) .*\r\n/m.exec(buffer)
      if (!match) return
      const end = match.index + match[0].length
      const reply = buffer.slice(0, end)
      buffer = buffer.slice(end)
      waiting.shift()?.(reply)
    }
  })
  const next = () => new Promise((resolve) => waiting.push(resolve))
  const replies = [await next()]
  for (const line of lines) {
    socket.write(`${line}\r\n`)
    const reply = await next()
    replies.push(reply)
    if (!/^[23]/.test(reply)) break
  }
  socket.end()
  return replies
}

function startProxy() {
  const server = net.createServer((socket) => {
    let head = ''
    socket.on('error', () => {})
    socket.on('data', (chunk) => {
      head += chunk.toString('latin1')
      const end = head.indexOf('\r\n')
      if (end < 0 && head.length < 4096) return
      const [method, target] = head.slice(0, end < 0 ? 4096 : end).split(' ')
      proxied.push({ target: method === 'CONNECT' ? target : `${method} ${target}`, step: currentStep, at: new Date().toISOString() })
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    })
  })
  server.listen(ports.proxy, '127.0.0.1')
  cleanups.push(() => server.close())
}

function unexpectedRequests() {
  return proxied.filter((request) => !lookupHosts.includes(request.target))
}

const pinnedRuleCounts = [
  ['SpamRule', 68],
  ['SpamDnsblServer', 18],
  ['SpamTag', 433],
  ['SpamFileExtension', 132],
  ['HttpLookup', 4],
  ['MemoryLookupKey', 2084],
]

function spamRuleUpdates(log) {
  return (log.match(/\(spam\.rules-updated\) details = (\[\[.*?\]\])/g) ?? []).map((line) => JSON.parse(/details = (\[\[.*?\]\])/.exec(line)[1]))
}

function assertPinnedRules(updates) {
  assert.ok(updates.length > 0, 'the engine never finished loading the spam rules')
  for (const details of updates) {
    assert.deepEqual(
      details.map(([type, added, updated, unchanged, failures]) => [type, added + updated + unchanged, failures]),
      pinnedRuleCounts.map(([type, count]) => [type, count, 0]),
    )
  }
  assert.deepEqual(unexpectedRequests(), [], 'the engine reached past the spam lookups')
}

async function checkSpamRules() {
  step('loading the spam rules from the copy in the image')
  const updates = await until('the spam rules update', 120, () => {
    const found = spamRuleUpdates(engineFileLog())
    return found.length > 0 && found
  })
  assertPinnedRules(updates)
}

function serverEnvironment() {
  return {
    ...process.env,
    DATABASE_URL: `postgres://sesame:fictional-first-run-db@127.0.0.1:${ports.serverDatabase}/sesame?sslmode=disable`,
    SESAME_API_ADDR: `127.0.0.1:${ports.api}`,
    SESAME_WEB_ORIGIN: origins.web,
    SESAME_ADMIN_ORIGIN: origins.admin,
    SESAME_SESSION_SECURE: 'false',
    SESAME_ADMIN_SESSION_SECURE: 'false',
    SESAME_REGISTRATION_MODE: 'public',
    SESAME_ENV: 'development',
    SESAME_DEPLOYMENT_PROFILE: 'project',
    SESAME_CAPABILITY_SIGNING_KEY: secret(),
    SESAME_ADMIN_ENCRYPTION_KEY: secret(32, 'hex'),
    SESAME_ADMIN_IP_PEPPER: secret(32, 'hex'),
    SESAME_SYNC_OWNER_PEPPER: secret(32, 'hex'),
    SESAME_NAME_PEPPER: secret(32, 'hex'),
    SESAME_SMTP_ADDR: `127.0.0.1:${ports.catcher}`,
    SESAME_SMTP_FROM: 'Sesame <accounts@example.test>',
    SESAME_SMTP_ALLOW_INSECURE_LOCAL: 'true',
    SESAME_SIGNUP_WORK_BITS: '8',
    SESAME_ABUSE_REPORT_WORK_BITS: '8',
    SESAME_OIDC_ISSUER: origins.api,
    SESAME_OIDC_SIGNING_KEY: secret(),
    SESAME_OIDC_SIGNING_KEY_ID: 'first-run-test',
    SESAME_OIDC_SUBJECT_PEPPER: secret(),
    SESAME_NAME_PEPPER: secret(),
    SESAME_OIDC_CRYPTO_KEY: secret(),
    SESAME_OIDC_CLIENTS_JSON: JSON.stringify([
      { id: 'sesame-mail', redirectUris: [`${origins.mail}/callback`], postLogoutRedirectUris: [`${origins.mail}/`] },
      { id: 'other-app', redirectUris: [`${origins.other}/callback`], postLogoutRedirectUris: [`${origins.other}/`] },
    ]),
    SESAME_MAIL_PRIMARY_DOMAIN: domain,
    SESAME_MAIL_INTERNAL_SECRET: mailSecret,
    SESAME_MAIL_ORIGIN: origins.mail,
    SESAME_MAIL_OIDC_CLIENT_ID: 'sesame-mail',
  }
}

const mailSecret = secret(36)
let apiEnvironment

async function startServer() {
  step('starting the account server database')
  spawnSync('docker', ['rm', '--force', serverDatabase], { stdio: 'ignore' })
  run('docker', [
    'run', '--detach', '--name', serverDatabase,
    '--env', 'POSTGRES_USER=sesame', '--env', 'POSTGRES_PASSWORD=fictional-first-run-db', '--env', 'POSTGRES_DB=sesame',
    '--publish', `127.0.0.1:${ports.serverDatabase}:5432`, postgresImage,
  ])
  cleanups.push(() => spawnSync('docker', ['rm', '--force', serverDatabase], { stdio: 'ignore' }))
  await until('the account server database', 60, () =>
    spawnSync('docker', ['exec', serverDatabase, 'pg_isready', '-h', '127.0.0.1', '-U', 'sesame', '-d', 'sesame']).status === 0,
  )

  step('building the account server')
  const bin = join(work, 'bin')
  for (const command of ['api', 'migrate', 'adminctl']) {
    run('go', ['build', '-trimpath', '-o', join(bin, command), `./cmd/${command}`], {
      cwd: serverDir,
      env: { ...process.env, CGO_ENABLED: '0' },
    })
  }
  apiEnvironment = serverEnvironment()
  await until('the database migration', 30, () => spawnSync(join(bin, 'migrate'), [], { env: apiEnvironment }).status === 0)
  const log = join(work, 'api.log')
  const api = spawn(join(bin, 'api'), [], { env: apiEnvironment, stdio: ['ignore', 'pipe', 'pipe'] })
  const output = []
  api.stdout.on('data', (chunk) => output.push(chunk))
  api.stderr.on('data', (chunk) => output.push(chunk))
  cleanups.push(() => {
    api.kill('SIGTERM')
    writeFileSync(log, Buffer.concat(output))
  })
  await until('the account server', 60, async () => {
    if (api.exitCode !== null) throw new Error(`the account server exited\n${Buffer.concat(output)}`)
    const response = await fetch(`${origins.api}/.well-known/openid-configuration`)
    return response.status === 200
  })
  run(join(bin, 'adminctl'), ['bootstrap', 'operator.first-run@example.test'], { env: apiEnvironment })
  return bin
}

function engineEnvironment(secrets) {
  return {
    ...process.env,
    COMPOSE_FILE: [join(engineRoot, 'deploy/compose/compose.yaml'), join(here, 'compose.test.yaml')].join(':'),
    COMPOSE_PROJECT_NAME: project,
    SESAME_MAIL_ENGINE_IMAGE: process.env.SESAME_MAIL_ENGINE_IMAGE ?? 'sesame-mail-engine:local',
    SESAME_MAIL_DB_PASSWORD: secret(24),
    SESAME_MAIL_HOSTNAME: domain,
    SESAME_MAIL_PRIMARY_DOMAIN: domain,
    SESAME_MAIL_ALLOWED_DOMAINS: '',
    SESAME_OIDC_ISSUER: origins.api,
    SESAME_MAIL_DIRECTORY_URL: `http://127.0.0.1:${ports.api}`,
    SESAME_MAIL_OIDC_CLIENT_ID: 'sesame-mail',
    SESAME_MAIL_INTERNAL_SECRET: mailSecret,
    SESAME_MAIL_ORIGIN: origins.mail,
    SESAME_MAIL_SECRETS_DIR: secrets,
    SESAME_TEST_DIR: here,
    SESAME_TEST_PROXY_PORT: String(ports.proxy),
    SESAME_MAIL_LOG_LEVEL: 'info',
    SESAME_MAIL_CACHE_TTL_SECS: '5',
    SESAME_SMTP_RELAY_HOST: '127.0.0.1',
    SESAME_SMTP_RELAY_PORT: String(ports.catcher),
    SESAME_MAIL_PUBLIC_URL: 'http://127.0.0.1:55488',
  }
}

let engineEnvironmentInUse

function engineFileLog() {
  const files = mkdtempSync(join(work, 'engine-files-'))
  spawnSync('docker', ['compose', 'cp', 'mail-engine:/var/log/sesame-mail', files], { env: engineEnvironmentInUse, stdio: 'ignore' })
  return spawnSync('sh', ['-c', 'cat "$0"/*/* 2>/dev/null', files], { encoding: 'utf8' }).stdout
}

async function startEngine() {
  step('creating the engine certificate')
  const secrets = join(work, 'secrets')
  mkdirSync(secrets, { recursive: true })
  run('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
    '-subj', `/CN=${domain}`, '-addext', `subjectAltName=DNS:${domain},DNS:localhost,IP:127.0.0.1`,
    '-keyout', join(secrets, 'tls.key'), '-out', join(secrets, 'tls.crt'),
  ])
  chmodSync(secrets, 0o755)
  chmodSync(join(secrets, 'tls.key'), 0o644)
  chmodSync(join(secrets, 'tls.crt'), 0o644)
  const environment = engineEnvironment(secrets)
  engineEnvironmentInUse = environment
  cleanups.push(() => {
    const logs = spawnSync('docker', ['compose', 'logs', '--no-color'], { env: environment, encoding: 'utf8' })
    writeFileSync(join(work, 'engine.log'), `${logs.stdout}${logs.stderr}${engineFileLog()}`)
    spawnSync('docker', ['compose', '--profile', 'setup', 'down', '--volumes', '--remove-orphans'], { env: environment, stdio: 'ignore' })
  })
  for (const round of ['first', 'second']) {
    step(`applying the engine configuration, ${round} time`)
    await runWhileServing(join(engineRoot, 'deploy/compose/apply-config.sh'), [], { env: environment, stdio: ['ignore', 'inherit', 'inherit'] })
  }
}

const stack = {
  apiOrigin: origins.api,
  webOrigin: origins.web,
  issuer: origins.api,
  clientId: 'sesame-mail',
  redirectUri: `${origins.mail}/callback`,
  mailOrigin: origins.mail,
  jmapUrl: 'http://127.0.0.1:55488',
  legal: undefined,
  bin: undefined,
  invite(email) {
    const output = run(join(stack.bin, 'adminctl'), email ? ['invite', email] : ['invite'], { env: apiEnvironment })
    return new URL(/https?:\/\/\S+/.exec(output)[0]).searchParams.get('invite')
  },
  async waitForServerMail(to, subject) {
    const message = await until(`"${subject}" mail for ${to}`, 30, () =>
      caught.find((item) => item.to.includes(to) && item.raw.includes(subject)),
    )
    return message.raw.replace(/=\r?\n/g, '').replace(/=3D/g, '=')
  },
}

function legalVersions() {
  const source = readFileSync(join(serverDir, 'internal/httpapi/auth_routes.go'), 'utf8')
  return {
    terms: /termsVersion\s*=\s*"([^"]+)"/.exec(source)[1],
    privacy: /privacyVersion\s*=\s*"([^"]+)"/.exec(source)[1],
  }
}

function gpgText(home, args) {
  return run('gpg', ['--homedir', home, '--batch', ...args])
}

function encryptedPart(raw) {
  const match = /-----BEGIN PGP MESSAGE-----[\s\S]+?-----END PGP MESSAGE-----/.exec(raw)
  assert.ok(match, 'the stored copy holds no PGP message')
  return match[0]
}

async function journey() {
  const keys = join(work, 'keys')
  mkdirSync(keys, { recursive: true, mode: 0o700 })
  const people = {}
  for (const name of ['ada', 'grace']) {
    step(`creating ${name} and signing in to Mail`)
    const account = await createUsernameAccount(stack, { username: name, password: `fictional first run password ${name}`, inviteCode: stack.invite() })
    const signed = await signInToMail(stack, account)
    assert.equal(signed.grantedScope, 'openid email profile')
    const mailbox = await mailApi(stack, signed, 'POST', '/v1/mail/mailbox', {})
    assert.equal(mailbox.status, 201, `mailbox for ${name} returned ${mailbox.status}: ${JSON.stringify(mailbox.body)}`)
    const key = createPgpKey(keys, `${name}@${domain}`)
    const published = await mailApi(stack, signed, 'PUT', '/v1/mail/pgp-key', { publicKey: key.publicKey })
    assert.ok(published.status < 300, `key for ${name} returned ${published.status}: ${JSON.stringify(published.body)}`)
    const opened = await jmapSession(stack, signed)
    assert.equal(opened.jmap.username, `${name}@${domain}`)
    assert.ok((await mailboxes(opened)).inbox, `${name} has no inbox`)
    people[name] = { ...opened, key }
  }
  const { ada, grace } = people

  step('finding Grace key through WKD')
  const wkdHash = /^\s+([a-z0-9]{32})@/m.exec(gpgText(grace.key.home, ['--with-wkd-hash', '--list-keys', `grace@${domain}`]))?.[1]
  assert.ok(wkdHash, 'gpg printed no WKD hash')
  const wkd = await fetch(`${origins.api}/.well-known/openpgpkey/${domain}/hu/${wkdHash}?l=grace`)
  assert.equal(wkd.status, 200, `WKD returned ${wkd.status}`)
  const wkdKey = Buffer.from(await wkd.arrayBuffer())
  const shown = spawnSync('gpg', ['--homedir', ada.key.home, '--batch', '--with-colons', '--import-options', 'show-only', '--import'], { input: wkdKey })
  assert.match(shown.stdout.toString(), new RegExp(`fpr:+${grace.key.fingerprint}:`))

  step('sending from Ada to Grace')
  const subject = `First run hello ${Date.now()}`
  const sent = await send(ada, { from: `ada@${domain}`, to: [`grace@${domain}`], subject, text: 'Hello Grace, this is a fictional first run message.' })
  assert.ok(sent.submission?.created?.send, `the send was refused: ${JSON.stringify(sent.submission ?? sent.error)}`)
  const received = await waitForEmail(grace, (email) => email.subject === subject)
  assert.equal(received.from[0].email, `ada@${domain}`)
  const storedPlain = await downloadBlob(grace, received.blobId)
  assert.ok(!storedPlain.includes('fictional first run message'), 'the stored copy is readable without Grace key')
  assert.match(decryptWith(grace.key, encryptedPart(storedPlain)), /fictional first run message/)

  step('sending from an alias claimed while the token is live')
  const alias = await mailApi(stack, ada, 'POST', '/v1/mail/aliases', { localPart: 'ada.alias' })
  assert.ok(alias.status < 300, `alias returned ${alias.status}: ${JSON.stringify(alias.body)}`)
  const aliasSubject = `Alias hello ${Date.now()}`
  await until('the alias identity', 30, async () => {
    const attempt = await send(ada, { from: `ada.alias@${domain}`, to: [`grace@${domain}`], subject: aliasSubject, text: 'Sent from an alias.' })
    return attempt.submission?.created?.send
  }).catch((error) => assert.fail(`the alias could not send with the existing token: ${error.message}`))
  const aliasMail = await waitForEmail(grace, (email) => email.subject === aliasSubject)
  assert.equal(aliasMail.from[0].email, `ada.alias@${domain}`)

  step('disabling the alias')
  const disabled = await mailApi(stack, ada, 'DELETE', `/v1/mail/aliases/${alias.body.id}`)
  assert.equal(disabled.status, 204, `disabling the alias returned ${disabled.status}`)
  await until('the disabled alias refusing mail', 30, async () => {
    const replies = await smtpConversation(25, ['EHLO partner.test', 'MAIL FROM:<someone@partner.test>', `RCPT TO:<ada.alias@${domain}>`])
    return /^5/.test(replies.at(-1))
  })
  const afterDisable = await send(ada, { from: `ada.alias@${domain}`, to: [`grace@${domain}`], subject: `Disabled alias ${Date.now()}`, text: 'Should not leave.' })
  assert.ok(!afterDisable.submission?.created?.send, `a disabled alias still sends: ${JSON.stringify(afterDisable.submission)}`)

  step('refusing senders Ada does not own')
  const accountId = ada.jmap.accountId
  const boxes = await mailboxes(ada)
  const [[, identities]] = await jmap(ada, [['Identity/get', { accountId, ids: null }, '0']])
  const identity = identities.list.find((item) => item.email === `ada@${domain}`)
  for (const [label, headerFrom, envelopeFrom] of [
    ['Envelope spoof', `ada@${domain}`, `grace@${domain}`],
    ['Header spoof', `grace@${domain}`, `ada@${domain}`],
  ]) {
    const spoofSubject = `${label} ${Date.now()}`
    const responses = await jmap(ada, [
      ['Email/set', { accountId, create: { d: { mailboxIds: { [boxes.drafts]: true }, from: [{ email: headerFrom }], to: [{ email: `grace@${domain}` }], subject: spoofSubject, bodyValues: { b: { value: 'spoof probe' } }, textBody: [{ partId: 'b', type: 'text/plain' }] } } }, 'e'],
      ['EmailSubmission/set', { accountId, create: { s: { identityId: identity.id, emailId: '#d', envelope: { mailFrom: { email: envelopeFrom }, rcptTo: [{ email: `grace@${domain}` }] } } } }, 's'],
    ])
    const submission = responses.find(([name]) => name === 'EmailSubmission/set')?.[1]
    const refusedAtSubmission = Boolean(submission?.notCreated?.s)
    const delivered = await waitForEmail(grace, (email) => email.subject === spoofSubject, 8).then(() => true, () => false)
    assert.equal(delivered, false, `${label} reached Grace: ${JSON.stringify(submission)}`)
    if (!refusedAtSubmission) {
      const [[, status]] = await jmap(ada, [['EmailSubmission/get', { accountId, ids: [submission.created.s.id] }, '0']])
      assert.match(JSON.stringify(status.list[0]?.deliveryStatus ?? {}), /"delivered":"no"|5\.7\.\d/, `${label} was not refused: ${JSON.stringify(status)}`)
    }
  }

  step('sending end to end encrypted mail')
  const secretLine = `Encrypted line ${Date.now()}`
  const armored = encryptTo(ada.key, grace.key.publicKey, `Content-Type: text/plain; charset=utf-8\r\n\r\n${secretLine}\r\n`)
  const e2eSubject = `E2E hello ${Date.now()}`
  const boundary = 'first-run-boundary'
  const raw = [
    `From: <ada@${domain}>`,
    `To: <grace@${domain}>`,
    `Subject: ${e2eSubject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${Date.now()}@${domain}>`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: application/pgp-encrypted',
    '',
    'Version: 1',
    '',
    `--${boundary}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    '',
    armored.trim(),
    '',
    `--${boundary}--`,
    '',
  ].join('\r\n')
  const e2e = await send(ada, { from: `ada@${domain}`, to: [`grace@${domain}`], raw })
  assert.ok(e2e.submission?.created?.send, `the encrypted send was refused: ${JSON.stringify(e2e.submission ?? e2e.error)}`)
  const e2eMail = await waitForEmail(grace, (email) => email.subject === e2eSubject)
  const stored = await downloadBlob(grace, e2eMail.blobId)
  assert.equal(stored.match(/-----BEGIN PGP MESSAGE-----/g).length, 1)
  assert.ok(!stored.includes(secretLine), 'the secret is visible in the stored copy')
  assert.ok(decryptWith(grace.key, encryptedPart(stored)).includes(secretLine))

  step('refusing sign-in before STARTTLS on the submission port')
  const plainAuth = await smtpConversation(55487, ['EHLO client.test', `AUTH PLAIN ${Buffer.from(`\0ada@${domain}\0fictional`).toString('base64')}`])
  assert.doesNotMatch(plainAuth[1], /AUTH/, 'the submission port offers AUTH before STARTTLS')
  assert.match(plainAuth[1], /STARTTLS/)
  assert.match(plainAuth.at(-1), /^5/, `AUTH before STARTTLS was not refused: ${plainAuth.join('')}`)

  step('receiving mail from outside')
  const inboundSubject = `Inbound hello ${Date.now()}`
  const inbound = await smtpConversation(25, [
    'EHLO partner.test',
    'MAIL FROM:<someone@partner.test>',
    `RCPT TO:<grace@${domain}>`,
    'DATA',
    `From: <someone@partner.test>\r\nTo: <grace@${domain}>\r\nSubject: ${inboundSubject}\r\n\r\nHello from outside.\r\n.`,
    'QUIT',
  ])
  assert.match(inbound[5], /^250/, `inbound mail was refused: ${inbound.join('')}`)
  const inboundMail = await waitForEmail(grace, (email) => email.subject === inboundSubject)
  assert.equal(inboundMail.from[0].email, 'someone@partner.test')
  step('dropping Authentication-Results that claim this server')
  const resultsOf = (email) => email.headers.filter((header) => header.name.toLowerCase() === 'authentication-results').map((header) => header.value.trim())
  const claimsHost = (value) => {
    const id = value.replace(/^(?:\s|\([^)]*\))*/, '').match(/^"?([^\s;("]+)/)?.[1] ?? ''
    return id.toLowerCase().replace(/\.$/, '') === domain
  }
  const forgedSubject = `Forged results ${Date.now()}`
  const forgedRaw = [
    `From: <ada@${domain}>`,
    `To: <grace@${domain}>`,
    `Subject: ${forgedSubject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <forged-${Date.now()}@${domain}>`,
    `Authentication-Results: ${domain}; dmarc=pass header.from=bank.example`,
    `authentication-results: (relay) "${domain.toUpperCase()}";`,
    '\tdkim=pass header.d=bank.example',
    'Authentication-Results: mx.partner.test; spf=pass smtp.mailfrom=partner.test',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Forged results probe.',
    '',
  ].join('\r\n')
  const forged = await send(ada, { from: `ada@${domain}`, to: [`grace@${domain}`], raw: forgedRaw })
  assert.ok(forged.submission?.created?.send, `the forged results send was refused: ${JSON.stringify(forged.submission ?? forged.error)}`)
  const forgedMail = await waitForEmail(grace, (email) => email.subject === forgedSubject)
  assert.deepEqual(resultsOf(forgedMail).filter(claimsHost), [], 'a submitted message kept results that claim this server')
  assert.ok(resultsOf(forgedMail).some((value) => value.startsWith('mx.partner.test')), 'results from another host were removed')

  const forgedInboundSubject = `Forged inbound results ${Date.now()}`
  const forgedInbound = await smtpConversation(25, [
    'EHLO partner.test',
    'MAIL FROM:<someone@partner.test>',
    `RCPT TO:<grace@${domain}>`,
    'DATA',
    `From: <someone@partner.test>\r\nTo: <grace@${domain}>\r\nSubject: ${forgedInboundSubject}\r\nAuthentication-Results: ${domain}; dmarc=pass header.from=bank.example\r\n\r\nHello from outside.\r\n.`,
    'QUIT',
  ])
  assert.match(forgedInbound[5], /^250/, `inbound mail was refused: ${forgedInbound.join('')}`)
  const forgedInboundMail = await waitForEmail(grace, (email) => email.subject === forgedInboundSubject)
  const ownResults = resultsOf(forgedInboundMail).filter(claimsHost)
  assert.equal(ownResults.length, 1, `expected only the server's own results: ${JSON.stringify(resultsOf(forgedInboundMail))}`)
  assert.doesNotMatch(ownResults[0], /bank\.example/)
  assert.ok(claimsHost(resultsOf(forgedInboundMail)[0]), 'the server results are not the topmost')

  const unknown = await smtpConversation(25, ['EHLO partner.test', 'MAIL FROM:<someone@partner.test>', `RCPT TO:<nobody@${domain}>`])
  assert.match(unknown.at(-1), /^550/, `an unknown recipient was accepted: ${unknown.join('')}`)

  step('refusing outside mail on the free plan')
  const externalSubject = `External ${Date.now()}`
  const external = await send(ada, { from: `ada@${domain}`, to: ['friend@partner.test'], subject: externalSubject, text: 'Should be refused on the free plan.' })
  const externalId = external.submission?.created?.send?.id
  if (externalId) {
    await until('the external refusal', 20, async () => {
      const [[, status]] = await jmap(ada, [['EmailSubmission/get', { accountId, ids: [externalId] }, '0']])
      return /paid Sesame Mail plan/.test(JSON.stringify(status.list[0]?.deliveryStatus ?? {}))
    })
  } else {
    assert.match(JSON.stringify(external.submission?.notCreated ?? external.error), /paid Sesame Mail plan|forbidden/i)
  }
  assert.equal(caught.some((item) => item.raw.includes(externalSubject)), false, 'free plan mail left the host')

  step('reporting abuse')
  const reporter = browser(origins.api, origins.web)
  await reporter.protect()
  const reportBody = {
    name: 'Grace Fictional',
    email: 'grace.first-run@example.test',
    reportedAddress: `ada@${domain}`,
    kind: 'phishing',
    details: 'A first run test message claimed to come from my own address.',
    headers: `From: <grace@${domain}>\nSubject: Header spoof`,
    bonaFide: true,
  }
  expect(await reporter.call('POST', '/v1/abuse/reports', { json: { ...reportBody, work: await proveWork(reporter, 'abuse-report') } }), 202, 'abuse report')
  const rows = run('docker', ['exec', serverDatabase, 'psql', '-U', 'sesame', '-d', 'sesame', '-tAc', "select category, status from sesame_support_requests where category = 'abuse'"])
  assert.match(rows, /^abuse\|open$/m)

  step('keeping Mail closed to tokens and accounts it should not serve')
  const carolEmail = 'carol.first-run@example.test'
  const carol = await createAccount(stack, { email: carolEmail, password: 'fictional first run password carol', inviteCode: stack.invite(carolEmail) })
  const carolMail = await signInToMail(stack, carol)
  const noMailbox = await fetch(`${stack.jmapUrl}/jmap/session`, { headers: { authorization: `Bearer ${carolMail.accessToken}` } })
  assert.notEqual(noMailbox.status, 200, 'the engine opened a session for an account with no mailbox')
  const withoutName = await mailApi(stack, carolMail, 'POST', '/v1/mail/mailbox', {})
  assert.equal(withoutName.status, 409, `mailbox without a username returned ${withoutName.status}`)
  assert.equal(withoutName.body?.error?.code, 'username_required')
  await chooseUsername(carol, 'carol')
  assert.equal((await mailApi(stack, carolMail, 'POST', '/v1/mail/mailbox', {})).status, 201)
  const otherApp = await signInToMail({ ...stack, clientId: 'other-app', redirectUri: `${origins.other}/callback`, mailOrigin: origins.other }, carol)
  const wrongAudience = await fetch(`${stack.jmapUrl}/jmap/session`, { headers: { authorization: `Bearer ${otherApp.accessToken}` } })
  assert.equal(wrongAudience.status, 401, 'the engine accepted a token issued to another app')
  const noKey = await smtpConversation(25, ['EHLO partner.test', 'MAIL FROM:<someone@partner.test>', `RCPT TO:<carol@${domain}>`])
  assert.match(noKey.at(-1), /^4/, `mail for a mailbox with no key was not deferred: ${noKey.join('')}`)
  await jmapSession(stack, carolMail)
  run('docker', ['exec', serverDatabase, 'psql', '-U', 'sesame', '-d', 'sesame', '-tAc', `update sesame_accounts set suspended_at = now() where email = '${carolEmail}'`])
  await until('the suspended account losing Mail', 30, async () => {
    const response = await fetch(`${stack.jmapUrl}/jmap/session`, { headers: { authorization: `Bearer ${carolMail.accessToken}` } })
    return response.status === 401 || response.status === 403
  })

  step('checking that the engine fetched no address data and logged no mail content')
  const engineLog = engineFileLog()
  assert.match(engineLog, /Authentication successful/, 'the engine log could not be read')
  assert.doesNotMatch(engineLog, /Downloaded ASN\/Geo data/)
  const mailContent = {
    'a subject': [subject, aliasSubject, e2eSubject, inboundSubject, externalSubject],
    'a message body': ['fictional first run message', 'Sent from an alias', 'Hello from outside', 'Should be refused on the free plan', secretLine],
    'an access token': [ada.accessToken, grace.accessToken, carolMail.accessToken, otherApp.accessToken],
  }
  for (const [label, values] of Object.entries(mailContent)) {
    for (const value of values) assert.ok(!engineLog.includes(value), `the engine log holds ${label}`)
  }
  assertPinnedRules(spamRuleUpdates(engineLog))
}

let failed = false
try {
  startCatcher()
  startProxy()
  stack.legal = legalVersions()
  stack.bin = await startServer()
  await startEngine()
  await checkSpamRules()
  await journey()
  step('passed')
} catch (error) {
  failed = true
  console.error(error)
} finally {
  for (const cleanup of cleanups.reverse()) {
    try {
      await cleanup()
    } catch (error) {
      console.error(error)
    }
  }
  if (failed) {
    for (const name of ['api.log', 'engine.log']) {
      try {
        console.error(`----- ${name}\n${readFileSync(join(work, name), 'utf8').slice(-20000)}`)
      } catch {}
    }
  }
  if (!process.env.SESAME_KEEP_FIRST_RUN) rmSync(work, { recursive: true, force: true })
  else console.log(`first run files kept in ${work}`)
}
process.exitCode = failed ? 1 : 0
