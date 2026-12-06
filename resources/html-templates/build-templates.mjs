import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

const dir = dirname(fileURLToPath(import.meta.url))

function minifyHtml(source) {
  return source
    .replace(/\r\n/g, '\n')
    .replace(/>\s+</g, '> <')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n+/g, ' ')
    .trim()
}

function minifyCss(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\s+/g, ' ')
    .replace(/\s*([{}:;,>~])\s*/g, '$1')
    .replace(/;}/g, '}')
    .trim()
}

const cssMin = minifyCss(readFileSync(join(dir, 'ui.css'), 'utf8'))
const jsSource = readFileSync(join(dir, 'ui.js'), 'utf8')
const hash = createHash('sha256').update(cssMin).update('\0').update(jsSource).digest('hex').slice(0, 12)

writeFileSync(join(dir, 'ui.hash'), hash, 'utf8')
writeFileSync(join(dir, 'ui.css.min.gz'), gzipSync(Buffer.from(cssMin, 'utf8'), { level: 9 }))
writeFileSync(join(dir, 'ui.js.min.gz'), gzipSync(Buffer.from(jsSource, 'utf8'), { level: 9 }))

for (const name of ['login.html', 'calendar-rsvp.html']) {
  const raw = readFileSync(join(dir, name), 'utf8').replaceAll('ui-HASH', `ui-${hash}`)
  const min = minifyHtml(raw)
  writeFileSync(join(dir, `${name}.min`), min, 'utf8')
  writeFileSync(join(dir, `${name}.min.gz`), gzipSync(Buffer.from(min, 'utf8'), { level: 9 }))
}

for (const name of ['calendar-invite.html', 'calendar-alarm.html']) {
  const raw = readFileSync(join(dir, name), 'utf8')
  const min = minifyHtml(raw)
  writeFileSync(join(dir, `${name}.min`), min, 'utf8')
}
