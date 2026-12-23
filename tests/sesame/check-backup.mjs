import { readFileSync } from 'node:fs'
import { checkBackup } from './transfer.mjs'

let result = { state: 'invalid' }
try {
  const { observer, receipt } = JSON.parse(readFileSync(0, 'utf8'))
  result = await checkBackup(observer, receipt)
} catch {}
console.log(JSON.stringify(result))
if (result.state !== 'ok') process.exitCode = 1
