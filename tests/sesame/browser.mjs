import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { createServer } from 'node:http'
import { extname, join, resolve } from 'node:path'

const button = (page, name) => page.getByRole('button', { name, exact: typeof name === 'string' }).first()
const password = () => randomBytes(24).toString('hex')
const file = { name: 'sample.bin', mimeType: 'application/octet-stream', buffer: randomBytes(1024) }

function build(dir, output, settings) {
  execFileSync(join(dir, 'node_modules/.bin/vite'), ['build', '--outDir', output], {
    cwd: dir, env: { ...process.env, ...settings }, stdio: 'pipe',
  })
  return output
}

async function serve(origin, root) {
  const { port, host } = new URL(origin)
  const paths = new Set(readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile()).map(entry => join(entry.parentPath, entry.name)))
  const types = { '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.svg': 'image/svg+xml', '.html': 'text/html' }
  const server = createServer((request, response) => {
    const path = request.headers['sec-fetch-mode'] === 'navigate' ? 'index.html' : request.url.split('?')[0]
    const file = join(root, path)
    if (request.headers.host !== host || !paths.has(file)) return response.writeHead(404).end()
    response.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' })
    response.end(readFileSync(file))
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(Number(port), '127.0.0.1', resolve))
  return server
}

async function download(page, trigger) {
  const [item] = await Promise.all([page.waitForEvent('download'), trigger.click()])
  try {
    assert.equal(await item.failure(), null)
    return readFileSync(await item.path())
  } finally {
    await item.delete()
  }
}

async function signIn(user, stack, activate) {
  const { page, username, login, passphrase } = user
  await page.context().clearCookies()
  await page.goto(stack.mailOrigin)
  await page.locator('button.primary-button').click()
  await page.click('a.auth-submit')
  await page.fill('#auth-identity', username)
  await page.fill('#auth-password', login)
  await page.click('button.auth-submit')
  await page.waitForURL(/oauth\/login/)
  await page.click('button.auth-submit')
  if (activate) {
    await page.locator('input[autocomplete=new-password]').fill(passphrase)
    const [published, backup] = await Promise.all([
      page.waitForResponse(r => r.url().endsWith('/v1/mail/pgp-key') && r.request().method() === 'PUT'),
      download(page, button(page, 'Open mailbox')),
    ])
    user.key = backup.toString()
    assert.ok(user.key.includes('BEGIN PGP PRIVATE KEY BLOCK'))
    assert.ok(published.ok())
  }
  await button(page, 'Compose').waitFor()
}

async function openMailbox(context, stack, username, step, existing) {
  const page = await context.newPage()
  page.setDefaultTimeout(15000)
  const user = existing ?? { username, login: password(), passphrase: password(), failures: [] }
  user.page = page
  user.totals = {}
  page.on('response', async response => {
    if (response.status() >= 500) user.failures.push(response.status())
    const request = response.request()
    if (request.method() !== 'POST' || new URL(response.url()).origin !== stack.jmapUrl ||
        !request.headers()['content-type']?.includes('application/json')) return
    const body = await response.json().catch(() => null)
    for (const [name, data] of body?.methodResponses ?? []) {
      if (name === 'Mailbox/get') {
        for (const box of data.list) user.totals[box.role] = box.totalEmails
      }
    }
  })
  if (existing) {
    await signIn(user, stack, false)
    await unlock(user)
    return user
  }
  step(`registering ${username} and saving the recovery code`)
  const invite = stack.invite()
  assert.ok(invite)
  await page.goto(`${stack.webOrigin}/register?invite=${encodeURIComponent(invite)}`)
  await page.locator('#auth-username').waitFor()
  assert.equal(await page.locator('#auth-recovery-email').count(), 0)
  await page.fill('#auth-username', username)
  await page.fill('#auth-password', user.login)
  await page.locator('label[for="auth-legal"]').click()
  await page.click('button.auth-submit')
  const recovery = await download(page, button(page, 'Download'))
  assert.ok(recovery.length > 0)
  await page.locator('label[for="recovery-code-saved"]').click()
  await button(page, /Continue|Open account|Go to account|Finish/).click()
  await page.waitForURL(url => url.pathname.startsWith('/account'))
  step(`signing in and opening the mailbox for ${username}`)
  await signIn(user, stack, true)
  return user
}

async function keyAction(page, name) {
  await button(page, /Account menu/).click()
  await page.getByRole('menuitem', { name, exact: true }).click()
}

async function unlock({ page, key, passphrase }) {
  await keyAction(page, 'Unlock key')
  await page.getByLabel('Armored private key').fill(key)
  await page.getByLabel('Unlock passphrase').fill(passphrase)
  await button(page, 'Unlock').click()
  await button(page, 'Lock key').waitFor()
  await button(page, /^Inbox/).click()
}

async function read(page, text) {
  const row = page.locator('.message-list .message-row').first()
  for (let attempt = 0; attempt < 25 && !(await row.isVisible()); attempt++) {
    await button(page, 'Refresh').click()
    await row.waitFor({ timeout: 1000 }).catch(() => {})
  }
  await row.click()
  await button(page, 'Decrypt').click()
  await page.locator('.reading-body').filter({ hasText: text }).waitFor()
}

async function loseReplyResponse(page, stack, checkLayout) {
  let submissions = 0
  let accepted = false
  await page.route(`${stack.jmapUrl}/jmap/**`, async route => {
    const request = route.request()
    if (request.method() !== 'POST' || !request.headers()['content-type']?.includes('application/json') ||
        !request.postDataJSON().methodCalls?.some(([name]) => name === 'EmailSubmission/set')) return route.continue()
    submissions++
    const data = stack.submit
      ? await stack.submit(request)
      : await (await route.fetch({ maxRedirects: 0 })).json()
    accepted = data.methodResponses.some(([name, result]) => name === 'EmailSubmission/set' && result.created?.sm?.id)
    await route.abort('connectionreset')
  })
  await button(page, 'Reply').click()
  await page.locator('[contenteditable=true]').fill('Fictional reply')
  await page.getByText('End-to-end encrypted', { exact: true }).first().waitFor()
  await page.locator('.save-state').filter({ hasText: /^Saved$/ }).waitFor()
  await button(page, 'Send').click()
  const warning = page.locator('.composer-error').filter({ hasText: 'Check Sent' })
  await warning.waitFor()
  if (checkLayout) await checkWarning(page, warning)
  assert.ok(accepted)
  assert.ok((await page.locator('[contenteditable=true]').innerText()).includes('Fictional reply'))
  return () => assert.equal(submissions, 1)
}

async function checkWarning(page, warning) {
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 840 })
    for (const colorScheme of ['dark', 'light']) {
      await page.emulateMedia({ colorScheme })
      await page.locator(`html[data-theme="${colorScheme}"]`).waitFor()
      await warning.waitFor()
      assert.ok(await warning.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth))
      if (process.env.SESAME_RENDER_DIR) {
        await warning.screenshot({ path: join(process.env.SESAME_RENDER_DIR, `warning-${width}-${colorScheme}.png`), animations: 'disabled' })
      }
    }
  }
}

function checkCounts(user, retainedDraft) {
  assert.equal(user.totals.inbox, 1)
  assert.equal(user.totals.sent, 1)
  assert.equal(user.totals.drafts, retainedDraft ? 1 : 0)
  assert.deepEqual(user.failures, [])
}

export async function browserJourney({ stack, serverDir, domain, work, step, restore }) {
  const { chromium } = await import(resolve(process.env.PLAYWRIGHT_MODULE))
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN, args: stack.browserArgs })
  const servers = []
  try {
    if (!stack.browserArgs) {
      step('building the account and Mail apps for loopback')
      const account = build(join(serverDir, 'web/account'), join(work, 'account'), {
        VITE_SESAME_API_URL: stack.apiOrigin, VITE_SESAME_SITE_ORIGIN: stack.webOrigin,
      })
      const mail = build(resolve(process.env.SESAME_MAIL_DIR), join(work, 'mail'), {
        VITE_SESAME_OIDC_ISSUER: stack.issuer, VITE_SESAME_JMAP_URL: stack.jmapUrl,
        VITE_SESAME_ACCOUNT_API_URL: stack.apiOrigin, VITE_SESAME_ACCOUNT_ORIGIN: stack.webOrigin,
        VITE_SESAME_MAIL_DOMAIN: domain, VITE_SESAME_MAIL_HOSTNAME: domain,
      })
      servers.push(await serve(stack.webOrigin, account))
      servers.push(await serve(stack.mailOrigin, mail))
    }
    async function open(username, existing) {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
      await context.route('**/*', route => {
        switch (new URL(route.request().url()).origin) {
          case stack.mailOrigin:
          case stack.webOrigin:
          case stack.apiOrigin:
          case stack.jmapUrl: return route.continue()
          default: return route.abort()
        }
      })
      return openMailbox(context, stack, username, step, existing)
    }
    const ada = await open('ada')
    const grace = await open('grace')
    const a = ada.page
    const g = grace.page
    step('saving a draft with a binary attachment')
    await button(a, 'Compose').click()
    const to = a.getByRole('combobox', { name: 'To', exact: true })
    await to.fill(`grace@${domain}`)
    await to.press('Enter')
    await a.getByPlaceholder('Subject').fill('Winter notes')
    await a.locator('[contenteditable=true]').fill('Fictional winter message')
    await a.locator('[data-composer] input[type=file]').setInputFiles(file)
    await a.getByText('End-to-end encrypted', { exact: true }).first().waitFor()
    await a.locator('.save-state').filter({ hasText: /^Saved$/ }).waitFor()
    await button(a, 'Close and keep draft').click()
    step('reloading and unlocking the draft')
    await a.reload()
    await signIn(ada, stack, false)
    await unlock(ada)
    await button(a, /^Drafts/).click()
    await a.locator('.message-list .message-row').first().click()
    await a.getByText('Fictional winter message', { exact: true }).first().waitFor()
    await button(a, 'Remove sample.bin').waitFor()
    step('sending encrypted mail and comparing decrypted bytes')
    await a.getByText('End-to-end encrypted', { exact: true }).first().waitFor()
    await button(a, 'Send').click()
    await button(a, 'Undo').waitFor()
    step('checking the recipient inbox')
    await read(g, 'Fictional winter message')
    assert.ok((await download(g, button(g, 'Save'))).equals(file.buffer))
    step('locking and unlocking the recipient')
    await keyAction(g, 'Lock key')
    await g.getByText('Settings under Encryption', { exact: true }).waitFor()
    assert.ok(!(await g.locator('body').innerText()).includes('Fictional winter message'))
    assert.equal(await g.locator('.decrypted-files').count(), 0)
    await unlock(grace)
    await read(g, 'Fictional winter message')
    step(restore ? 'accepting a reply before backup' : 'replying and reconnecting')
    await a.context().setOffline(true)
    assert.equal(await a.evaluate(() => navigator.onLine), false)
    const checkSubmissions = await loseReplyResponse(g, stack, !restore)
    if (restore) {
      await Promise.all([a.context().close(), g.context().close()])
      checkSubmissions()
      const restart = await restore()
      step('unlocking both restored accounts in new browser profiles')
      await open(ada.username, ada)
      await read(ada.page, 'Fictional reply')
      await open(grace.username, grace)
      await read(grace.page, 'Fictional winter message')
      assert.ok((await download(grace.page, button(grace.page, 'Save'))).equals(file.buffer))
      step('opening the retained reply draft after recovery')
      await button(grace.page, /^Drafts/).click()
      await grace.page.locator('.message-list .message-row').first().click()
      await grace.page.locator('[contenteditable=true]').filter({ hasText: 'Fictional reply' }).waitFor()
      await button(grace.page, 'Close and keep draft').click()
      for (const user of [ada, grace]) checkCounts(user, user === grace)
      restart()
    } else {
      await a.context().setOffline(false)
      assert.equal(await a.evaluate(() => navigator.onLine), true)
      await button(a, /^Inbox/).click()
      await read(a, 'Fictional reply')
    }
    checkSubmissions()
    step('checking Inbox and Sent totals after signing back in')
    for (const user of [ada, grace]) {
      user.totals = {}
      await signIn(user, stack, false)
      checkCounts(user, user === grace)
    }
    checkSubmissions()
  } finally {
    await browser.close()
    for (const server of servers) server.close()
  }
}
