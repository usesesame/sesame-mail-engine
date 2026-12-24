import assert from 'node:assert/strict'
import { once } from 'node:events'
import http from 'node:http'
import { createPgpKey, createUsernameAccount, downloadBlob, expect, jmapSession, mailApi, send, signInToMail, useSieveScript, waitForEmail } from './journey.mjs'

const holdFile = '/var/lib/stalwart/hold-mail-deletions'
const pause = (seconds) => new Promise((resolve) => setTimeout(resolve, seconds * 1000))

export async function checkMailDeletion({ stack, domain, keys, neighbour, step, until, compose, engineQuery, accountQuery, engineLog, smtpConversation, stopApi, launchApi, deferred }) {
  const deletions = () => Number(accountQuery('select count(*) from sesame_mail_deletions'))
  const removals = () => engineQuery("select encode(substring(v from 1 for 8), 'hex') from u where substring(k from 1 for 1) = 'S'::bytea")
    .split('\n').filter(Boolean).map((time) => parseInt(time, 16))
  const bodies = () => new Set(engineQuery("select encode(k, 'hex') from t").split('\n').filter(Boolean))
  const queueIds = () => engineQuery("select encode(k, 'hex') from e").split('\n').filter(Boolean)
  const queued = () => queueIds().length
  const letOpenUploadsEnd = () => {
    const twoHoursAgo = (Math.floor(Date.now() / 1000) - 7200).toString(16).padStart(16, '0')
    engineQuery(`update u set v = decode('${twoHoursAgo}', 'hex') || substring(v from 9) where substring(k from 1 for 1) = 'S'::bytea`)
  }
  const restartHard = () => {
    compose('kill', '--signal', 'SIGKILL', 'mail-engine')
    compose('up', '-d', '--no-build', '--wait', '--wait-timeout', '90', 'mail-engine')
  }

  const deliver = async (address, subject, from = 'someone@partner.test') => {
    const answers = await smtpConversation(25, [
      'EHLO partner.test',
      `MAIL FROM:<${from}>`,
      `RCPT TO:<${address}>`,
      'DATA',
      `From: <${from}>\r\nTo: <${address}>\r\nSubject: ${subject}\r\n\r\nFictional mail.\r\n.`,
      'QUIT',
    ])
    assert.match(answers[5], /^250/)
  }

  step('opening a mailbox that will be deleted')
  const staying = `Mail that stays ${Date.now()}`
  await deliver(neighbour.key.address, staying)
  const kept = await waitForEmail(neighbour, (email) => email.subject === staying)
  await useSieveScript(neighbour, 'require ["vacation"]; vacation "Back soon.";')
  await deliver(neighbour.key.address, `Mail that gets a reply ${Date.now()}`, 'first@waiting.test')
  await until("the neighbour's reply", 60, () => deferred.some(({ from, recipient }) => from === '' && recipient === 'first@waiting.test'))
  await useSieveScript(neighbour)
  const [neighbourReply] = queueIds()
  assert.equal(queued(), 1)
  const before = bodies()
  const password = 'fictional first run password dave'
  const account = await createUsernameAccount(stack, { username: 'dave', password, inviteCode: stack.invite() })
  const signed = await signInToMail(stack, account)
  assert.equal((await mailApi(stack, signed, 'POST', '/v1/mail/mailbox', {})).status, 201)
  const key = createPgpKey(keys, `dave@${domain}`)
  assert.ok((await mailApi(stack, signed, 'PUT', '/v1/mail/pgp-key', { publicKey: key.publicKey })).status < 300)
  const dave = { ...(await jmapSession(stack, signed)), key }
  const greeting = `Mail that goes away ${Date.now()}`
  await deliver(key.address, greeting)
  await waitForEmail(dave, (email) => email.subject === greeting)
  const unsent = `Never delivered ${Date.now()}`
  const waiting = await send(dave, { from: key.address, to: [neighbour.key.address], subject: unsent, text: 'Fictional waiting message.', holdFor: 1800 })
  assert.ok(waiting.submission?.created?.send, JSON.stringify(waiting.submission ?? waiting.error))
  const beforeUpload = bodies()
  await useSieveScript(dave, 'require ["vacation", "copy"]; redirect :copy "friend@waiting.test"; vacation "Away for good.";')
  const openUploads = new Set([...bodies()].filter((body) => !beforeUpload.has(body)))
  await deliver(key.address, `Mail that gets a reply ${Date.now()}`, 'second@waiting.test')
  await until('the reply and the forward', 60, () =>
    deferred.some(({ from, recipient }) => from === '' && recipient === 'second@waiting.test')
    && deferred.some(({ from, recipient }) => from === key.address && recipient === 'friend@waiting.test'))
  assert.equal(queued(), 4)
  const own = [...bodies()].filter((body) => !before.has(body) && !openUploads.has(body))
  assert.ok(own.length > 0)

  step('holding deletions on the engine host, then deleting the account')
  compose('exec', '-T', 'mail-engine', 'touch', holdFile)
  expect(await dave.session.call('POST', '/v1/account/reauthenticate', { json: { password } }), 204, 'reauthenticate')
  expect(await dave.session.call('POST', '/v1/account/delete', { json: { password } }), 204, 'delete account')
  assert.equal(deletions(), 1)
  await pause(80)
  assert.equal(queued(), 4)
  assert.deepEqual(removals(), [])
  assert.ok(own.every((body) => bodies().has(body)))

  step('stopping the account server, then releasing the hold')
  await stopApi()
  compose('exec', '-T', 'mail-engine', 'rm', holdFile)
  await pause(35)
  assert.deepEqual(removals(), [])
  const proxyMistake = http.createServer((_, response) => response.writeHead(404).end())
  proxyMistake.listen(new URL(stack.apiOrigin).port, '127.0.0.1')
  await once(proxyMistake, 'listening')
  try {
    await until('the missing route in the log', 60, () => engineLog().includes('The account server has no mail deletion route'))
    assert.deepEqual(removals(), [])
  } finally {
    proxyMistake.closeAllConnections()
    await new Promise((resolve) => proxyMistake.close(resolve))
  }
  await launchApi(stack.bin)
  await until('the mailbox leaving the engine', 90, () => removals()[0] > 0)
  assert.deepEqual(queueIds(), [neighbourReply])
  assert.equal(deletions(), 1)

  step('killing the engine before the bodies are cleared')
  const removed = removals()
  restartHard()
  await pause(35)
  assert.deepEqual(removals(), removed)
  assert.equal(deletions(), 1)

  step('clearing the bodies while an unreadable queued message is in doubt')
  const damaged = '0000000000000001'
  engineQuery(`insert into e (k, v) values (decode('${damaged}', 'hex'), decode('00', 'hex'))`)
  letOpenUploadsEnd()
  await until('the bodies leaving the engine', 120, () => {
    const left = bodies()
    return own.every((body) => !left.has(body))
  })
  await until('the unreadable message in the log', 60, () => engineLog().includes('A queued message could not be read'))
  assert.equal(removals().length, 1)
  assert.equal(deletions(), 1)

  step('forgetting the address once the queue is clear')
  engineQuery(`delete from e where k = decode('${damaged}', 'hex')`)
  restartHard()
  await until('the account server forgetting the deletion', 120, () => deletions() === 0)
  assert.deepEqual(removals(), [])
  assert.deepEqual(queueIds(), [neighbourReply])
  engineQuery(`delete from e where k = decode('${neighbourReply}', 'hex')`)
  engineQuery(`delete from q where substring(k from 17) = decode('${neighbourReply}', 'hex')`)
  const left = bodies()
  assert.deepEqual(own.filter((body) => left.has(body)), [])
  assert.ok((await downloadBlob(neighbour, kept.blobId)).length > 0)

  step('running the same deletion a second time')
  accountQuery(`insert into sesame_mail_deletions (address, deleted_at) values ('dave@${domain}', now() - interval '1 hour')`)
  await until('the repeated deletion', 90, () => removals()[0] > 0)
  letOpenUploadsEnd()
  restartHard()
  await until('the repeated deletion being forgotten', 120, () => deletions() === 0)

  step('refusing deletions that name somebody else')
  const alias = `ada.kept@${domain}`
  assert.ok((await mailApi(stack, neighbour, 'POST', '/v1/mail/aliases', { localPart: 'ada.kept' })).status < 300)
  await until('the alias reaching the engine', 30, async () =>
    (await send(neighbour, { from: alias, to: [neighbour.key.address], subject: `Alias kept ${Date.now()}`, text: 'Fictional.' })).submission?.created?.send)
  accountQuery(`delete from sesame_mail_aliases where address = '${alias}'`)
  accountQuery(`insert into sesame_mail_deletions (address, deleted_at) select address, now() - interval '1 hour' from (values ('${alias}'), ('${neighbour.key.address}')) named(address)`)
  await until('both refusals', 60, () => {
    const log = engineLog()
    return log.includes('name a mailbox that is not the deleted one') && log.includes('name an address that is in use again')
  })
  assert.deepEqual(removals(), [])
  assert.equal(deletions(), 2)
  accountQuery('delete from sesame_mail_deletions')
  assert.equal((await jmapSession(stack, neighbour)).jmap.accountId, neighbour.jmap.accountId)

  step('counting leftover mailboxes without names')
  accountQuery('alter table sesame_accounts disable trigger sesame_accounts_remove_mail_on_delete')
  assert.equal(accountQuery("with gone as (delete from sesame_accounts where username = 'carol' returning id) select count(*) from gone"), '1')
  accountQuery('alter table sesame_accounts enable trigger sesame_accounts_remove_mail_on_delete')
  restartHard()
  const counted = await until('the leftover count', 60, () =>
    engineLog().split('\n').findLast((line) => line.includes('Mailboxes left over from deleted accounts') && /total = 1\b/.test(line)))
  assert.ok(!counted.includes('@'), counted)
  const deletionLines = engineLog().split('\n').filter((line) => /deleted account|mail deletion/i.test(line))
  assert.ok(deletionLines.length >= 3)
  for (const line of deletionLines) assert.doesNotMatch(line, /@|dave/)
}
