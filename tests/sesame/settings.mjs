import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'

export function restoreSettings(root, data) {
  mkdirSync(root, { mode: 0o700 })
  execFileSync('tar', ['-C', root, '--same-permissions', '--no-same-owner', '-xf', '-'], {
    input: data, stdio: ['pipe', 'ignore', 'ignore'], timeout: 30000,
  })
}
