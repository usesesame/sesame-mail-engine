import { execFile } from 'node:child_process'
import { linkSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { validateReceipt } from './transfer.mjs'

export function independentCheck(observer, receipt) {
  const script = fileURLToPath(new URL('./check-backup.mjs', import.meta.url))
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, [script], { env: { PATH: process.env.PATH }, timeout: 130000 },
      (error, stdout) => {
        try {
          const result = JSON.parse(stdout)
          if (error ? error.code !== 1 || result.state === 'ok' : result.state !== 'ok') throw new Error()
          resolve(result)
        } catch { reject(new Error('Backup check failed')) }
      })
    child.stdin.on('error', () => {})
    child.stdin.end(JSON.stringify({ observer, receipt }))
  })
}

function newest(directory) {
  let latest = 0
  for (const file of readdirSync(directory)) {
    if (file.startsWith('.partial')) continue
    if (!/^[1-9][0-9]{0,15}\.json$/.test(file)) throw new Error('Invalid receipt name')
    latest = Math.max(latest, Number(file.slice(0, -5)))
  }
  return latest
}

export function latestReceipt(directory) {
  const capturedAt = newest(directory)
  if (!capturedAt) throw new Error('No recorded backup')
  let receipt
  try {
    receipt = JSON.parse(readFileSync(join(directory, capturedAt + '.json'), 'utf8'))
  } catch { throw new Error('Unreadable receipt') }
  validateReceipt(receipt)
  if (receipt.capturedAt !== capturedAt) throw new Error('Mismatched receipt')
  return receipt
}

export async function recordBackup(directory, observer, receipt) {
  const candidate = structuredClone(receipt)
  const result = await independentCheck(observer, candidate)
  if (result.state !== 'ok') throw new Error('Backup check failed')
  if (candidate.capturedAt <= newest(directory)) throw new Error('Backup already superseded')
  const temp = mkdtempSync(join(directory, '.partial-'))
  try {
    const file = join(temp, 'receipt')
    writeFileSync(file, JSON.stringify(candidate), { mode: 0o600, flag: 'wx', flush: true })
    linkSync(file, join(directory, candidate.capturedAt + '.json'))
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}
