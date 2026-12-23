import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { backup, newIdentity, recover } from './snapshot.mjs'

const keys = [
  'SESAME_CAPABILITY_SIGNING_KEY', 'SESAME_ADMIN_ENCRYPTION_KEY', 'SESAME_ADMIN_IP_PEPPER',
  'SESAME_SYNC_OWNER_PEPPER', 'SESAME_NAME_PEPPER', 'SESAME_OIDC_SIGNING_KEY',
  'SESAME_OIDC_SUBJECT_PEPPER', 'SESAME_OIDC_CRYPTO_KEY', 'SESAME_MAIL_INTERNAL_SECRET',
]
const files = ['tls.crt', 'tls.key', 'config.test.json']

export function exportLab(work, source, api, engine) {
  const identity = join(work, 'identity')
  const archive = join(work, 'snapshot')
  const recipient = newIdentity(identity)
  const settings = {}
  for (const key of keys) {
    assert.ok(api[key])
    settings[key] = api[key]
  }
  for (const file of files) {
    const directory = file === 'config.test.json' ? engine.SESAME_TEST_DIR : engine.SESAME_MAIL_SECRETS_DIR
    settings[file] = readFileSync(join(directory, file), 'utf8')
  }
  const receipt = backup(archive, recipient, name =>
    name === 'settings' ? Buffer.from(JSON.stringify(settings)) : source[name].dump())
  return function restoreLabFiles() {
    const { accounts, engine, settings: payload } = recover(archive, identity, receipt)
    const recovered = JSON.parse(payload)
    const credentials = {}
    for (const key of keys) {
      assert.ok(recovered[key] === settings[key])
      credentials[key] = recovered[key]
    }
    const directory = join(work, 'recovered')
    mkdirSync(directory)
    chmodSync(directory, 0o755)
    for (const file of files) {
      assert.ok(recovered[file] === settings[file])
      writeFileSync(join(directory, file), recovered[file], { flag: 'wx' })
      chmodSync(join(directory, file), 0o644)
    }
    return { accounts, engine, directory, credentials }
  }
}
