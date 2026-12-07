import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { gunzipSync } from 'node:zlib'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const baseCommit = 'a0b3c630c1dab5b43ab83e9c64246b3bc1b9850e'

const allowedPrefixes = [
  'crates/directory/src/backend/sesame/',
  'deploy/compose/',
  'scripts/fork-boundary-check.mjs',
  'resources/html-templates/',
]

const allowedExactFiles = new Set([
  'AGENTS.md',
  'Dockerfile',
  'NOTICE',
  'crates/common/src/lib.rs',
  'crates/common/src/cache/directory.rs',
  'crates/directory/src/lib.rs',
  'crates/directory/src/backend/mod.rs',
  'crates/directory/src/backend/oidc/lookup.rs',
  'crates/directory/src/core/config.rs',
  'crates/directory/src/core/dispatch.rs',
  'crates/smtp/src/inbound/hooks/client.rs',
  'crates/smtp/src/inbound/hooks/message.rs',
])

function isAllowedPath(path) {
  if (allowedExactFiles.has(path)) return true
  return allowedPrefixes.some((prefix) => path.startsWith(prefix))
}

function changedFiles() {
  const tracked = execFileSync('git', ['diff', '--name-only', baseCommit], { cwd: root, encoding: 'utf8' })
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
  const untracked = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], { cwd: root, encoding: 'utf8' })
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
  return [...new Set([...tracked, ...untracked])].sort()
}

test('fork diff stays strictly inside the five approved touchpoints', () => {
  const files = changedFiles()
  const disallowed = files.filter((file) => !isAllowedPath(file))
  assert.deepEqual(disallowed, [], `Unexpected edits outside fork boundary: ${disallowed.join(', ')}`)
})

test('Dockerfile builds strictly AGPL-3.0-only with zero enterprise or exchange features', () => {
  const dockerfile = readFileSync(join(root, 'Dockerfile'), 'utf8')
  const featureFlags = [...dockerfile.matchAll(/--features\s+"([^"]+)"/g)].map((m) => m[1])
  assert.ok(featureFlags.length >= 2, 'Dockerfile must declare explicit --features for cook and build')
  for (const list of featureFlags) {
    const tokens = list.split(/\s+/).filter(Boolean)
    assert.ok(!tokens.includes('enterprise'), `enterprise feature forbidden in Dockerfile: ${list}`)
    assert.ok(!tokens.includes('exchange'), `exchange feature forbidden in Dockerfile: ${list}`)
    assert.ok(tokens.includes('postgres'), 'postgres feature must be enabled')
    assert.ok(tokens.includes('keep'), 'open-source keep clustering feature must be enabled')
  }
  assert.match(dockerfile, /--no-default-features/, 'Dockerfile must pass --no-default-features')
})

test('NOTICE preserves Stalwart Labs LLC AGPL-3.0-only attribution', () => {
  const notice = readFileSync(join(root, 'NOTICE'), 'utf8')
  assert.match(notice, /Stalwart Labs LLC/)
  assert.match(notice, /AGPL-3\.0-only/)
  assert.match(notice, /Section 13/)
})

test('compose stack mounts Postgres 18 at /var/lib/postgresql and never hardcodes hosted origins', () => {
  const compose = readFileSync(join(root, 'deploy', 'compose', 'compose.yaml'), 'utf8')
  assert.match(compose, /postgres:18/)
  assert.match(compose, /:\/var\/lib\/postgresql\b/)
  assert.doesNotMatch(compose, /:\/var\/lib\/postgresql\/data\b/)
  assert.doesNotMatch(compose, /account\.usesesame\.app/)
  assert.match(compose, /SESAME_MTA_HOOK_OMIT_BODY:\s*"?true"?/)
})

test('built-in AGPLv3 HTML templates carry Sesame Mail branding and matching 12-char ui.hash', () => {
  const dir = join(root, 'resources', 'html-templates')
  const hash = readFileSync(join(dir, 'ui.hash'), 'utf8')
  assert.match(hash, /^[0-9a-f]{12}$/, 'ui.hash must be exactly 12 lowercase hex characters')

  const uiCss = gunzipSync(readFileSync(join(dir, 'ui.css.min.gz'))).toString('utf8')
  const uiJs = gunzipSync(readFileSync(join(dir, 'ui.js.min.gz'))).toString('utf8')
  const loginGz = gunzipSync(readFileSync(join(dir, 'login.html.min.gz'))).toString('utf8')
  const rsvpGz = gunzipSync(readFileSync(join(dir, 'calendar-rsvp.html.min.gz'))).toString('utf8')
  const inviteMin = readFileSync(join(dir, 'calendar-invite.html.min'), 'utf8')
  const alarmMin = readFileSync(join(dir, 'calendar-alarm.html.min'), 'utf8')

  for (const content of [uiCss, uiJs, loginGz, rsvpGz, inviteMin, alarmMin]) {
    assert.doesNotMatch(content, /#db2d54|#bf1f45|#ff8199/i)
    assert.doesNotMatch(content, /aria-label="Stalwart"/)
  }
  assert.match(uiJs, /aria-label="Sesame Mail"/)
  assert.match(loginGz, new RegExp(`/ui-${hash}\\.css`))
  assert.match(loginGz, new RegExp(`/ui-${hash}\\.js`))
  assert.match(rsvpGz, new RegExp(`\\.\\./ui-${hash}\\.css`))
  assert.match(rsvpGz, new RegExp(`\\.\\./ui-${hash}\\.js`))
})
