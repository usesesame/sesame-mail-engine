import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { restoreSettings } from './settings.mjs'

test('a restrictive restore keeps the engine config readable and secrets private', t => {
  const work = mkdtempSync(join(tmpdir(), 'mail-modes-'))
  t.after(() => rmSync(work, { recursive: true, force: true }))
  const source = join(work, 'source')
  const target = join(work, 'target')
  mkdirSync(source, { mode: 0o700 })
  const modes = { 'config.json': 0o644, '.env': 0o600, 'tls.key': 0o400 }
  for (const [file, mode] of Object.entries(modes)) {
    writeFileSync(join(source, file), 'fixture')
    chmodSync(join(source, file), mode)
  }
  const bytes = execFileSync('tar', ['-C', source, '-cf', '-', '.'])
  const previous = process.umask(0o077)
  try {
    restoreSettings(target, bytes)
    assert.throws(() => restoreSettings(target, bytes), { code: 'EEXIST' })
  } finally { process.umask(previous) }
  for (const [file, mode] of Object.entries(modes)) {
    assert.equal(statSync(join(target, file)).mode & 0o777, mode, file)
  }
  assert.equal(statSync(target).mode & 0o777, 0o700)
})
