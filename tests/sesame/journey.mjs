import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'

export function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url')
}

export function browser(apiOrigin, webOrigin) {
  const cookies = new Map()
  let csrf = ''
  const call = async (method, path, { json, headers = {}, redirect = 'manual' } = {}) => {
    const url = new URL(path, apiOrigin)
    const outgoing = { origin: webOrigin, ...headers }
    if (cookies.size > 0 && url.origin === new URL(apiOrigin).origin) {
      outgoing.cookie = [...cookies].map(([name, value]) => `${name}=${value}`).join('; ')
    }
    if (csrf && method !== 'GET') outgoing['x-sesame-csrf'] = csrf
    if (json !== undefined) outgoing['content-type'] = 'application/json'
    const response = await fetch(url, {
      method,
      headers: outgoing,
      body: json === undefined ? undefined : JSON.stringify(json),
      redirect,
    })
    for (const set of response.headers.getSetCookie()) {
      const [pair] = set.split(';')
      const separator = pair.indexOf('=')
      const name = pair.slice(0, separator)
      const value = pair.slice(separator + 1)
      if (value === '' || /;\s*Max-Age=0/i.test(set)) cookies.delete(name)
      else cookies.set(name, value)
    }
    const text = await response.text()
    let body
    try {
      body = text ? JSON.parse(text) : undefined
    } catch {
      body = text
    }
    return { status: response.status, headers: response.headers, body }
  }
  return {
    call,
    async protect() {
      const response = await call('GET', '/v1/auth/csrf')
      assert.equal(response.status, 200, `csrf returned ${response.status}`)
      csrf = response.body.token
    },
  }
}

export function expect(response, status, label) {
  assert.equal(response.status, status, `${label} returned ${response.status}: ${JSON.stringify(response.body)}`)
  return response.body
}

function solveWork(challenge, bits) {
  for (let counter = 0; counter < 2 ** 32; counter += 1) {
    const digest = createHash('sha256').update(`${challenge}.${counter}`).digest()
    let zeros = 0
    for (const value of digest) {
      if (value === 0) {
        zeros += 8
        continue
      }
      zeros += Math.clz32(value) - 24
      break
    }
    if (zeros >= bits) return String(counter)
  }
  throw new Error('no work solution')
}

export async function proveWork(session, purpose) {
  const response = await session.call('POST', '/v1/auth/work-challenge', { json: { purpose } })
  if (response.status === 404) return undefined
  const issued = expect(response, 200, `${purpose} work challenge`)
  if (!issued.required) return undefined
  return { challenge: issued.challenge, counter: solveWork(issued.challenge, issued.bits) }
}

export async function createAccount(stack, { email, password, inviteCode }) {
  const session = browser(stack.apiOrigin, stack.webOrigin)
  await session.protect()
  expect(
    await session.call('POST', '/v1/auth/register', {
      json: {
        email,
        password,
        inviteCode,
        termsAccepted: true,
        termsVersion: stack.legal.terms,
        privacyAcknowledged: true,
        privacyVersion: stack.legal.privacy,
        work: await proveWork(session, 'register'),
      },
    }),
    202,
    `registration of ${email}`,
  )
  const message = await stack.waitForServerMail(email, 'Verify your Sesame account email')
  const token = decodeURIComponent(/#token=([A-Za-z0-9_%-]+)/.exec(message)[1])
  const confirmed = expect(
    await session.call('POST', '/v1/auth/email/verification/confirm', { json: { token, password } }),
    200,
    `verification of ${email}`,
  )
  assert.equal(confirmed.user.emailVerified, true)
  const signedIn = browser(stack.apiOrigin, stack.webOrigin)
  await signedIn.protect()
  expect(await signedIn.call('POST', '/v1/auth/login', { json: { email, password } }), 200, `sign-in of ${email}`)
  return { email, password, session: signedIn }
}

export async function createUsernameAccount(stack, { username, password, inviteCode }) {
  const session = browser(stack.apiOrigin, stack.webOrigin)
  await session.protect()
  const created = expect(
    await session.call('POST', '/v1/auth/register', {
      json: {
        username,
        password,
        inviteCode,
        termsAccepted: true,
        termsVersion: stack.legal.terms,
        privacyAcknowledged: true,
        privacyVersion: stack.legal.privacy,
        work: await proveWork(session, 'register'),
      },
    }),
    201,
    `registration of ${username}`,
  )
  assert.equal(created.user.username, username)
  assert.equal(created.user.ready, true)
  assert.equal(created.user.email, undefined)
  assert.match(created.recoveryCode, /^[0-9A-Z]{5}(-[0-9A-Z]{5}){4}$/)
  return { username, password, session }
}

export async function chooseUsername(account, username) {
  expect(await account.session.call('POST', '/v1/account/reauthenticate', { json: { password: account.password } }), 204, `confirmation for ${username}`)
  const chosen = expect(await account.session.call('POST', '/v1/account/username', { json: { username } }), 200, `username choice of ${username}`)
  assert.equal(chosen.user.username, username)
  return { ...account, username }
}

export async function signInToMail(stack, account, { scope = 'openid email profile' } = {}) {
  const discovery = await (await fetch(`${stack.issuer}/.well-known/openid-configuration`)).json()
  assert.equal(discovery.issuer, stack.issuer)
  const verifier = base64url(randomBytes(32))
  const challenge = base64url(createHash('sha256').update(verifier).digest())
  const state = base64url(randomBytes(16))
  const nonce = base64url(randomBytes(16))
  const authorize = new URL(discovery.authorization_endpoint)
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: stack.clientId,
    redirect_uri: stack.redirectUri,
    scope,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString()
  const started = await account.session.call('GET', authorize.toString())
  assert.equal(started.status, 302, `authorize returned ${started.status}: ${JSON.stringify(started.body)}`)
  let continueAt = started.headers.get('location')
  const login = new URL(continueAt)
  if (login.origin + login.pathname !== `${stack.apiOrigin}/oauth/authorize/callback`) {
    assert.equal(login.origin + login.pathname, `${stack.webOrigin}/oauth/login`)
    const requestId = login.searchParams.get('requestId') ?? login.searchParams.get('authRequestID') ?? login.searchParams.get('id')
    assert.ok(requestId, `login URL carried no request id: ${login}`)
    continueAt = expect(
      await account.session.call('POST', '/v1/account/oidc/approve', { json: { requestId } }),
      200,
      'sign-in approval',
    ).redirectUrl
  }
  const callback = await account.session.call('GET', continueAt)
  assert.equal(callback.status, 302, `callback returned ${callback.status}: ${JSON.stringify(callback.body)}`)
  const back = new URL(callback.headers.get('location'))
  assert.equal(back.origin + back.pathname, stack.redirectUri)
  assert.equal(back.searchParams.get('state'), state)
  const code = back.searchParams.get('code')
  assert.ok(code, `callback carried no code: ${back}`)
  const tokenResponse = await fetch(discovery.token_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: stack.mailOrigin },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: stack.redirectUri,
      client_id: stack.clientId,
      code_verifier: verifier,
    }),
  })
  const tokens = await tokenResponse.json()
  assert.equal(tokenResponse.status, 200, `token exchange returned ${tokenResponse.status}: ${JSON.stringify(tokens)}`)
  assert.ok(tokens.access_token)
  return { ...account, accessToken: tokens.access_token, idToken: tokens.id_token, grantedScope: tokens.scope }
}

export async function mailApi(stack, account, method, path, json) {
  const response = await fetch(new URL(path, stack.apiOrigin), {
    method,
    headers: {
      authorization: `Bearer ${account.accessToken}`,
      origin: stack.mailOrigin,
      ...(json === undefined ? {} : { 'content-type': 'application/json' }),
    },
    body: json === undefined ? undefined : JSON.stringify(json),
  })
  const text = await response.text()
  let body
  try {
    body = text ? JSON.parse(text) : undefined
  } catch {
    body = text
  }
  return { status: response.status, body }
}

export async function jmapSession(stack, account) {
  const response = await fetch(`${stack.jmapUrl}/jmap/session`, {
    headers: { authorization: `Bearer ${account.accessToken}`, origin: stack.mailOrigin },
  })
  const text = await response.text()
  assert.equal(response.status, 200, `JMAP session for ${account.email} returned ${response.status}: ${text}`)
  const session = JSON.parse(text)
  const accountId = session.primaryAccounts['urn:ietf:params:jmap:mail']
  assert.ok(accountId, 'the JMAP session has no mail account')
  return { ...account, jmap: { accountId, apiUrl: new URL(session.apiUrl, stack.jmapUrl).toString(), username: session.username } }
}

export async function openMailTogether(stack, account) {
  const opened = await Promise.all(Array.from({ length: 8 }, () => jmapSession(stack, account)))
  assert.equal(new Set(opened.map(({ jmap }) => jmap.accountId)).size, 1, 'one person was given several mailboxes')
  return opened[0]
}

export async function jmap(account, methodCalls, using = ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail', 'urn:ietf:params:jmap:submission']) {
  const response = await fetch(account.jmap.apiUrl, {
    method: 'POST',
    headers: { authorization: `Bearer ${account.accessToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ using, methodCalls }),
  })
  const text = await response.text()
  assert.equal(response.status, 200, `JMAP call returned ${response.status}: ${text}`)
  return JSON.parse(text).methodResponses
}

export async function mailboxes(account) {
  const [[, result]] = await jmap(account, [['Mailbox/get', { accountId: account.jmap.accountId, ids: null }, '0']])
  return Object.fromEntries(result.list.map((mailbox) => [mailbox.role ?? mailbox.name, mailbox.id]))
}

export async function send(account, { from, to, subject, text, raw, holdFor }) {
  const accountId = account.jmap.accountId
  const boxes = await mailboxes(account)
  const [[, identities]] = await jmap(account, [['Identity/get', { accountId, ids: null }, '0']])
  let identity = identities.list.find((item) => item.email.toLowerCase() === from.toLowerCase())
  if (!identity) {
    const [[, created]] = await jmap(account, [
      ['Identity/set', { accountId, create: { id: { email: from, name: '' } } }, '0'],
    ])
    assert.ok(created.created?.id, `identity for ${from} was refused: ${JSON.stringify(created.notCreated)}`)
    identity = created.created.id
  }
  let emailCreate
  if (raw) {
    const upload = await fetch(new URL(`/jmap/upload/${accountId}/`, account.jmap.apiUrl), {
      method: 'POST',
      headers: { authorization: `Bearer ${account.accessToken}`, 'content-type': 'message/rfc822' },
      body: raw,
    })
    const blob = await upload.json()
    assert.ok(upload.status === 200 || upload.status === 201, `upload returned ${upload.status}: ${JSON.stringify(blob)}`)
    const [[, imported]] = await jmap(account, [
      ['Email/import', { accountId, emails: { m: { blobId: blob.blobId, mailboxIds: { [boxes.drafts]: true }, keywords: { $draft: true } } } }, '0'],
    ])
    assert.ok(imported.created?.m, `import was refused: ${JSON.stringify(imported.notCreated)}`)
    emailCreate = imported.created.m.id
  }
  const calls = []
  if (!emailCreate) {
    calls.push([
      'Email/set',
      {
        accountId,
        create: {
          draft: {
            mailboxIds: { [boxes.drafts]: true },
            keywords: { $draft: true },
            from: [{ email: from }],
            to: to.map((email) => ({ email })),
            subject,
            bodyValues: { body: { value: text } },
            textBody: [{ partId: 'body', type: 'text/plain' }],
          },
        },
      },
      'e',
    ])
  }
  calls.push([
    'EmailSubmission/set',
    {
      accountId,
      create: {
        send: {
          identityId: identity.id ?? identity,
          emailId: emailCreate ?? '#draft',
          envelope: { mailFrom: holdFor ? { email: from, parameters: { HOLDFOR: String(holdFor) } } : { email: from }, rcptTo: to.map((email) => ({ email })) },
        },
      },
      onSuccessUpdateEmail: {
        '#send': { [`mailboxIds/${boxes.drafts}`]: null, [`mailboxIds/${boxes.sent}`]: true, 'keywords/$draft': null },
      },
    },
    's',
  ])
  const responses = await jmap(account, calls)
  const submission = responses.find(([name, , tag]) => name === 'EmailSubmission/set' && tag === 's')?.[1]
  const error = responses.find(([name]) => name === 'error')?.[1]
  return { submission, error, responses }
}

export async function useSieveScript(account, script) {
  const accountId = account.jmap.accountId
  const using = ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:sieve']
  if (!script) {
    const [[, stopped]] = await jmap(account, [['SieveScript/set', { accountId, onSuccessDeactivateScript: true }, '0']], using)
    assert.ok(stopped.newState, JSON.stringify(stopped))
    return
  }
  const upload = await fetch(new URL(`/jmap/upload/${accountId}/`, account.jmap.apiUrl), {
    method: 'POST',
    headers: { authorization: `Bearer ${account.accessToken}`, 'content-type': 'application/sieve' },
    body: script,
  })
  assert.ok(upload.ok, `script upload returned ${upload.status}`)
  const { blobId } = await upload.json()
  const [[, saved]] = await jmap(account, [
    ['SieveScript/set', { accountId, create: { script: { name: 'away', blobId } }, onSuccessActivateScript: '#script' }, '0'],
  ], using)
  assert.ok(saved.created?.script, `the script was refused: ${JSON.stringify(saved)}`)
}

export async function waitForEmail(account, predicate, seconds = 30) {
  const accountId = account.jmap.accountId
  const deadline = Date.now() + seconds * 1000
  for (;;) {
    const responses = await jmap(account, [
      ['Email/query', { accountId, sort: [{ property: 'receivedAt', isAscending: false }], limit: 20 }, 'q'],
      [
        'Email/get',
        {
          accountId,
          '#ids': { resultOf: 'q', name: 'Email/query', path: '/ids' },
          properties: ['id', 'subject', 'from', 'to', 'mailboxIds', 'blobId', 'bodyValues', 'textBody', 'headers'],
          fetchTextBodyValues: true,
        },
        'g',
      ],
    ])
    const list = responses.find(([name]) => name === 'Email/get')[1].list
    for (const email of list) if (await predicate(email)) return email
    if (Date.now() > deadline) {
      throw new Error(`no matching email for ${account.email}; saw ${list.map((email) => email.subject).join(', ')}`)
    }
    await new Promise((resolve) => setTimeout(resolve, 500))
  }
}

export async function downloadBlob(account, blobId) {
  const response = await fetch(new URL(`/jmap/download/${account.jmap.accountId}/${blobId}/message.eml?accept=message/rfc822`, account.jmap.apiUrl), {
    headers: { authorization: `Bearer ${account.accessToken}` },
  })
  assert.equal(response.status, 200, `download returned ${response.status}`)
  return Buffer.from(await response.arrayBuffer()).toString('utf8')
}

export function gpg(home, args, input) {
  const result = spawnSync('gpg', ['--homedir', home, '--batch', '--yes', '--pinentry-mode', 'loopback', '--passphrase', '', ...args], {
    input,
    encoding: 'utf8',
  })
  assert.equal(result.status, 0, `gpg ${args[0]} failed: ${result.stderr}`)
  return result.stdout
}

export function createPgpKey(root, address) {
  const home = join(root, `gnupg-${address.replace(/[^a-z0-9]/gi, '-')}`)
  mkdirSync(home, { recursive: true, mode: 0o700 })
  gpg(home, ['--quick-generate-key', `<${address}>`, 'ed25519', 'sign', '1y'])
  const fingerprint = /fpr:+([0-9A-F]{40}):/.exec(gpg(home, ['--with-colons', '--list-keys', address]))[1]
  gpg(home, ['--quick-add-key', fingerprint, 'cv25519', 'encr', '1y'])
  return { home, address, fingerprint, publicKey: gpg(home, ['--armor', '--export', address]) }
}

export function encryptTo(sender, recipientPublicKey, text) {
  gpg(sender.home, ['--import'], recipientPublicKey)
  const recipient = /fpr:+([0-9A-F]{40}):/.exec(gpg(sender.home, ['--with-colons', '--import-options', 'show-only', '--import'], recipientPublicKey))[1]
  return gpg(sender.home, ['--armor', '--trust-model', 'always', '--encrypt', '--recipient', recipient, '--recipient', sender.fingerprint], text)
}

export function decryptWith(owner, armored) {
  return gpg(owner.home, ['--decrypt'], armored)
}

export function encryptedPart(raw) {
  const match = /-----BEGIN PGP MESSAGE-----[\s\S]+?-----END PGP MESSAGE-----/.exec(raw)
  assert.ok(match, 'the stored copy holds no PGP message')
  return match[0]
}

export function waitForStoredMail(owner, subject, seconds) {
  return waitForEmail(owner, async (email) => {
    assert.ok(!email.subject.includes(subject), `the stored copy shows its subject: ${subject}`)
    if (email.subject !== '[...]') return false
    const stored = await downloadBlob(owner, email.blobId)
    return decryptWith(owner.key, encryptedPart(stored)).includes(`Subject: ${subject}`)
  }, seconds)
}
