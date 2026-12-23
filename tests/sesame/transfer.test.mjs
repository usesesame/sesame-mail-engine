import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newIdentity, recover } from './snapshot.mjs'
import { capture, upload, download, checkBackup } from './transfer.mjs'
import { storageFixture } from './storage-fixture.mjs'
import { independentCheck, latestReceipt, recordBackup } from './receipts.mjs'

const sample = name => Buffer.from('fictional ' + name)
async function lab(t) {
  const root = mkdtempSync(join(tmpdir(), 'mail-transfer-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const store = await storageFixture(root)
  t.after(() => store.close())
  const identity = join(root, 'identity')
  const spool = join(root, 'spool')
  const recipient = newIdentity(identity)
  const desired = capture(spool, recipient, sample)
  return { ...store, identity, recipient, spool, desired, target: join(root, 'download') }
}

test('the writer, observer and recovery reader work independently', async t => {
  const { writer, observer, reader, requests, spool, desired, identity, target } = await lab(t)
  writeFileSync(join(spool, 'unrelated'), 'local only')
  const receipt = await upload(writer, spool, desired)
  assert.deepEqual(requests.map(r => r.file), ['accounts.age', 'engine.age', 'settings.age', 'complete.json'])
  rmSync(spool, { recursive: true })
  const now = desired.capturedAt + 26 * 3600000
  assert.deepEqual(await checkBackup(observer, receipt, now), { state: 'ok', ageSeconds: 93600 })
  assert.ok(requests.slice(4).every(r => r.action === 'head' || r.action === 'retention'))
  assert.equal((await checkBackup(observer, receipt, now + 1)).state, 'stale')
  assert.equal((await checkBackup(observer, receipt, desired.capturedAt - 1)).state, 'invalid')
  await download(reader, receipt, target)
  assert.ok(recover(target, identity, desired.components).engine.equals(sample('engine')))
  await assert.rejects(download(reader, receipt, target))
  assert.ok(recover(target, identity, desired.components).accounts.equals(sample('accounts')))
})

test('incomplete transfers and modified spools cannot publish the marker', async t => {
  const { writer, requests, observer, spool, desired, faults } = await lab(t)
  faults.reject = 'settings.age'
  await assert.rejects(upload(writer, spool, desired))
  assert.ok(!requests.some(r => r.file === 'complete.json'))
  delete faults.reject
  const receipt = await upload(writer, spool, desired)
  assert.equal((await checkBackup(observer, receipt)).state, 'ok')
  writeFileSync(join(spool, 'engine.age'), 'changed')
  await assert.rejects(upload(writer, spool, desired))
  assert.equal(requests.filter(r => r.action === 'put' && r.file === 'complete.json').length, 1)
})

test('a later version cannot change the approved restore point', async t => {
  const { writer, observer, reader, spool, desired, target, objects } = await lab(t)
  const receipt = await upload(writer, spool, desired)
  const later = await upload(writer, spool, desired)
  assert.ok(receipt.versions.complete.id !== later.versions.complete.id)
  assert.equal((await checkBackup(observer, later, desired.capturedAt + 27 * 3600000)).state, 'stale')
  objects.delete(later.versions.engine.id)
  assert.equal((await checkBackup(observer, later)).state, 'missing')
  assert.equal((await checkBackup(observer, receipt)).state, 'ok')
  objects.get(receipt.versions.engine.id).data[10] ^= 1
  await assert.rejects(download(reader, receipt, target))
  assert.ok(!existsSync(target))
})

test('credentials are scoped and the client rejects an untrusted certificate', async t => {
  const { writer, observer, reader, spool, desired, target } = await lab(t)
  await assert.rejects(upload(observer, spool, desired))
  await assert.rejects(upload({ ...writer, ca: '/dev/null' }, spool, desired))
  const receipt = await upload(writer, spool, desired)
  assert.equal((await checkBackup(reader, receipt)).state, 'unavailable')
  for (const role of [writer, observer]) await assert.rejects(download(role, receipt, target))
  assert.ok(!existsSync(target))
})

test('every component and the marker require the correct version and retention', async t => {
  const { writer, observer, spool, desired, faults, objects } = await lab(t)
  const receipt = await upload(writer, spool, desired)
  for (const { id } of Object.values(receipt.versions)) {
    const object = objects.get(id)
    const original = object.retention
    for (const [value, expected] of [['', 'unavailable'], [original + original, 'unavailable'],
      [original.replace(/<RetainUntilDate>.*?</, '<RetainUntilDate>2030-02-31T12:00:00Z<'), 'unavailable'],
      [original.replace('COMPLIANCE', 'GOVERNANCE'), 'unprotected'],
      [original.replace(/<RetainUntilDate>.*?</, '<RetainUntilDate>2000-01-01T00:00:00.000Z<'), 'unprotected']]) {
      object.retention = value
      assert.equal((await checkBackup(observer, receipt)).state, expected)
    }
    object.retention = original
  }
  faults.wrongVersion = true
  assert.equal((await checkBackup(observer, receipt)).state, 'invalid')
})

test('invalid receipts fail before any request and never echo input', async t => {
  const { writer, observer, spool, desired, requests } = await lab(t)
  const receipt = await upload(writer, spool, desired)
  const before = requests.length
  for (const change of [
    r => { r.environment = 'production' }, r => { r.capturedAt = null },
    r => { r.components.engine = 'bad' }, r => { r.components.extra = 'unexpected' },
    r => { r.versions.engine.id = 'null' }, r => { r.versions.settings.id = '../unexpected' }, r => { delete r.versions.complete },
    r => { r.versions.accounts.size = -1 }, r => { r.capturedAt++ },
  ]) {
    const altered = structuredClone(receipt)
    change(altered)
    assert.deepEqual(await checkBackup(observer, altered), { state: 'invalid' })
  }
  assert.equal(requests.length, before)
})

test('lost acknowledgements never produce a receipt or trigger an automatic retry', async t => {
  const { writer, observer, spool, desired, faults, objects, requests } = await lab(t)
  for (const [file, count] of [['engine.age', 2], ['complete.json', 4]]) {
    const before = objects.size
    faults.disconnect = file
    await assert.rejects(upload(writer, spool, desired), /unavailable/)
    assert.equal(objects.size - before, count)
    assert.equal(requests.length, objects.size)
    assert.equal(requests.at(-1).file, file)
  }
  delete faults.disconnect
  const receipt = await upload(writer, spool, desired)
  assert.equal((await independentCheck(observer, receipt)).state, 'ok')
})

test('the separate checker reports failures without revealing request or object details', async t => {
  const { writer, observer, spool, desired, faults, requests } = await lab(t)
  const receipt = await upload(writer, spool, desired)
  const before = requests.length
  assert.deepEqual(await independentCheck(observer, { ...receipt, extra: true }), { state: 'invalid' })
  assert.deepEqual(await independentCheck({ ...observer, secret: writer.secret }, receipt), { state: 'unavailable' })
  assert.equal(requests.length, before)
  faults.reject = 'settings.age'
  assert.deepEqual(await independentCheck(observer, receipt), { state: 'unavailable' })
  assert.ok(requests.slice(before).every(r => ['head', 'retention'].includes(r.action)))
})

test('a failed download leaves no partial files and can be retried from the receipt', async t => {
  const { writer, reader, spool, desired, target, objects, faults } = await lab(t)
  const receipt = await upload(writer, spool, desired)
  const contents = () => readdirSync(join(spool, '..')).sort()
  const before = contents()
  faults.reject = 'settings.age'
  await assert.rejects(download(reader, receipt, target), /unavailable/)
  assert.deepEqual(contents(), before)
  delete faults.reject
  const marker = objects.get(receipt.versions.complete.id).data
  marker[0] ^= 1
  await assert.rejects(download(reader, receipt, target), /invalid/)
  assert.deepEqual(contents(), before)
  marker[0] ^= 1
  await download(reader, receipt, target)
  assert.deepEqual(readdirSync(target).sort(), ['accounts.age', 'engine.age', 'settings.age'])
})

test('a late daily check still needs 88 full days of remaining protection', async t => {
  const { writer, observer, spool, desired, objects } = await lab(t)
  const receipt = await upload(writer, spool, desired)
  const now = desired.capturedAt + 26 * 3600000
  const stored = objects.get(receipt.versions.complete.id)
  const date = new Date(desired.capturedAt + 89 * 86400000).toISOString()
  stored.retention = stored.retention.replace(/<RetainUntilDate>.*?</, '<RetainUntilDate>' + date + '<')
  assert.equal((await checkBackup(observer, receipt, now)).state, 'unprotected')
})

test('an unversioned upload cannot produce a receipt', async t => {
  const { writer, spool, desired, faults } = await lab(t)
  faults.unversioned = true
  await assert.rejects(upload(writer, spool, desired), /invalid/)
})

test('the owner history refuses stale or replayed receipts and preserves earlier recovery points', async t => {
  const { writer, observer, spool, desired, faults, recipient } = await lab(t)
  const history = join(spool, '..', 'receipts')
  mkdirSync(history, { mode: 0o700 })
  assert.throws(() => latestReceipt(history))
  const first = await upload(writer, spool, desired)
  faults.reject = 'complete.json'
  await assert.rejects(recordBackup(history, observer, first))
  assert.deepEqual(readdirSync(history), [])
  delete faults.reject
  await recordBackup(history, observer, first)
  const next = join(spool, '..', 'next')
  const later = await upload(writer, next, capture(next, recipient, sample))
  faults.reject = 'settings.age'
  await assert.rejects(recordBackup(history, observer, later))
  assert.equal(latestReceipt(history).setId, first.setId)
  delete faults.reject
  await recordBackup(history, observer, later)
  for (const replay of [first, later]) await assert.rejects(recordBackup(history, observer, replay))
  assert.equal(latestReceipt(history).setId, later.setId)
  assert.equal(readdirSync(history).length, 2)
  const file = join(history, later.capturedAt + '.json')
  assert.equal(statSync(file).mode & 0o777, 0o600)
  writeFileSync(join(history, '.partial'), 'interrupted')
  assert.equal(latestReceipt(history).setId, later.setId)
  writeFileSync(file, JSON.stringify(first))
  assert.throws(() => latestReceipt(history))
  writeFileSync(file, '{')
  assert.throws(() => latestReceipt(history))
})
