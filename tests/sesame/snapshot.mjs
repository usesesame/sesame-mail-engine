import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const names = ['accounts', 'engine', 'settings']
const digest = data => createHash('sha256').update(data).digest('hex')

function age(command, args, input) {
  const result = spawnSync(command, args, { input, maxBuffer: 64 * 1024 * 1024, timeout: 30000 })
  if (result.status !== 0) throw new Error(`${command} failed`)
  return result.stdout
}

export function newIdentity(identity) {
  age('age-keygen', ['-o', identity])
  return age('age-keygen', ['-y', identity]).toString().trim()
}

export function backup(path, recipient, exportPart) {
  const stage = mkdtempSync(path + '.partial-')
  const receipt = {}
  try {
    for (const name of names) {
      const part = exportPart(name)
      if (!Buffer.isBuffer(part) || !part.length) throw new Error('Empty export')
      const sealed = age('age', ['-r', recipient], part)
      writeFileSync(join(stage, name + '.age'), sealed, { mode: 0o600, flag: 'wx' })
      receipt[name] = digest(sealed)
    }
    renameSync(stage, path)
    return receipt
  } finally {
    rmSync(stage, { recursive: true, force: true })
  }
}

export function recover(path, identity, receipt) {
  const result = {}
  for (const name of names) {
    const sealed = readFileSync(join(path, name + '.age'))
    if (digest(sealed) !== receipt[name]) throw new Error('Unexpected backup component')
    result[name] = age('age', ['-d', '-i', identity], sealed)
  }
  return result
}

function completion(receipt) {
  return Buffer.from(JSON.stringify({ environment: 'mail-test', components: receipt }))
}

export function publishCopy(spool, store, receipt) {
  const marker = completion(receipt)
  const copy = join(store, 'mail-test', digest(marker))
  mkdirSync(copy, { recursive: true, mode: 0o700 })
  for (const name of names) {
    const file = name + '.age'
    const bytes = readFileSync(join(spool, file))
    if (digest(bytes) !== receipt[name]) throw new Error('Spool changed')
    const destination = join(copy, file)
    try {
      writeFileSync(destination, bytes, { flag: 'wx', mode: 0o600 })
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
    if (digest(readFileSync(destination)) !== receipt[name]) throw new Error('Unexpected stored component')
  }
  writeFileSync(join(copy, 'complete.json'), marker, { flag: 'wx', mode: 0o600 })
  return copy
}

export function recoverCopy(copy, identity, receipt) {
  if (!readFileSync(join(copy, 'complete.json')).equals(completion(receipt))) {
    throw new Error('Unexpected completion record')
  }
  return recover(copy, identity, receipt)
}
