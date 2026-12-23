import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { backup, newIdentity, publishCopy, recover, recoverCopy } from './snapshot.mjs'

const sample = name => Buffer.from(`fictional ${name} material`)

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'mail-snapshot-'))
  t.after(() => rmSync(root, { force: true, recursive: true }))
  const identity = join(root, 'identity')
  const recipient = newIdentity(identity)
  const path = join(root, 'backup')
  return { root, identity, recipient, path }
}

test('round trips a private, complete set without writing cleartext to the archive', t => {
  const { identity, recipient, path } = fixture(t)
  const receipt = backup(path, recipient, sample)
  assert.equal(statSync(path).mode & 0o777, 0o700)
  assert.deepEqual(readdirSync(path).sort(), ['accounts.age', 'engine.age', 'settings.age'])
  const result = recover(path, identity, receipt)
  for (const name of ['accounts', 'engine', 'settings']) {
    const file = join(path, name + '.age')
    assert.equal(statSync(file).mode & 0o777, 0o600)
    assert.ok(!readFileSync(file).includes(sample(name)))
    assert.ok(result[name].equals(sample(name)))
  }
  assert.throws(() => backup(path, recipient, sample))
  assert.ok(recover(path, identity, receipt).engine.equals(sample('engine')))
})

test('interruption and empty exports leave no published set or staging data', t => {
  const { root, recipient, path } = fixture(t)
  assert.throws(() => backup(path, recipient, name => {
    if (name === 'engine') throw new Error('interrupted')
    return sample(name)
  }), /interrupted/)
  assert.throws(() => backup(path, recipient, () => Buffer.alloc(0)))
  assert.equal(existsSync(path), false)
  assert.deepEqual(readdirSync(root), ['identity'])
})

test('rejects the wrong decryption key and a stale receipt', t => {
  const { root, recipient, path, identity } = fixture(t)
  const receipt = backup(path, recipient, sample)
  const other = join(root, 'other')
  newIdentity(other)
  assert.throws(() => recover(path, other, receipt))
  const stale = backup(join(root, 'prior'), recipient, sample)
  assert.throws(() => recover(path, identity, stale))
})

for (const part of ['engine', 'settings']) {
  for (const fault of ['missing', 'truncated', 'swapped', 'modified']) {
    test(`rejects a ${fault} ${part} component`, t => {
      const { recipient, path, identity } = fixture(t)
      const receipt = backup(path, recipient, sample)
      const entry = join(path, part + '.age')
      const bytes = readFileSync(entry)
      if (fault === 'missing') rmSync(entry)
      if (fault === 'truncated') writeFileSync(entry, bytes.subarray(0, -1))
      if (fault === 'swapped') writeFileSync(entry, readFileSync(join(path, 'accounts.age')))
      if (fault === 'modified') {
        bytes[0] ^= 1
        writeFileSync(entry, bytes)
      }
      assert.throws(() => recover(path, identity, receipt))
    })
  }
}

test('copies only sealed assets to the test prefix and recovers without the spool', t => {
  const { root, recipient, path, identity } = fixture(t)
  const receipt = backup(path, recipient, sample)
  writeFileSync(join(path, 'unrelated'), 'local only')
  const store = join(root, 'destination')
  const copy = publishCopy(path, store, receipt)
  assert.deepEqual(readdirSync(store), ['mail-test'])
  assert.deepEqual(readdirSync(copy).sort(), ['accounts.age', 'complete.json', 'engine.age', 'settings.age'])
  assert.throws(() => publishCopy(path, store, receipt))
  rmSync(path, { recursive: true })
  const restored = recoverCopy(copy, identity, receipt)
  for (const key of Object.keys(receipt)) assert.ok(restored[key].equals(sample(key)))
  const stale = backup(join(root, 'other'), recipient, sample)
  assert.throws(() => recoverCopy(copy, identity, stale))
  writeFileSync(join(copy, 'complete.json'), JSON.stringify(stale))
  assert.throws(() => recoverCopy(copy, identity, receipt))
})

test('interruption before the last asset leaves no completion record', t => {
  const { root, recipient, path, identity } = fixture(t)
  const receipt = backup(path, recipient, sample)
  const store = join(root, 'destination')
  const last = readFileSync(join(path, 'settings.age'))
  rmSync(join(path, 'settings.age'))
  assert.throws(() => publishCopy(path, store, receipt))
  const prefix = join(store, 'mail-test')
  const partial = join(prefix, readdirSync(prefix)[0])
  assert.deepEqual(readdirSync(partial).sort(), ['accounts.age', 'engine.age'])
  assert.throws(() => recoverCopy(partial, identity, receipt))
  writeFileSync(join(path, 'settings.age'), last)
  assert.equal(publishCopy(path, store, receipt), partial)
  assert.ok(recoverCopy(partial, identity, receipt).engine.equals(sample('engine')))
})

test('an intact completion record cannot hide a replaced object', t => {
  const { root, recipient, path, identity } = fixture(t)
  const receipt = backup(path, recipient, sample)
  const copy = publishCopy(path, join(root, 'destination'), receipt)
  writeFileSync(join(copy, 'accounts.age'), readFileSync(join(copy, 'engine.age')))
  assert.throws(() => recoverCopy(copy, identity, receipt))
})
