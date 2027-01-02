import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { gunzipSync } from 'node:zlib'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const baseCommit = 'a0b3c630c1dab5b43ab83e9c64246b3bc1b9850e'

const allowedPrefixes = [
  '.github/workflows/',
  'crates/directory/src/backend/sesame/',
  'deploy/compose/',
  'tests/sesame/',
  'scripts/fork-boundary-check.mjs',
  'resources/html-templates/',
  'resources/spam-filter/',
]

const allowedExactFiles = new Set([
  '.github/DISCUSSION_TEMPLATE/community-discussions.yml',
  '.github/ISSUE_TEMPLATE/bug-report.yml',
  '.github/ISSUE_TEMPLATE/config.yml',
  '.github/ISSUE_TEMPLATE/confirmed_issue.yml',
  '.github/PULL_REQUEST_TEMPLATE.md',
  'AGENTS.md',
  'CONTRIBUTING.md',
  'Dockerfile',
  'README.md',
  'docs/hero.png',
  'SECURITY.md',
  'NOTICE',
  'Cargo.lock',
  'crates/services/Cargo.toml',
  'crates/services/src/lib.rs',
  'crates/services/src/sesame_deletions.rs',
  'crates/services/src/sesame_deletions/plan.rs',
  'crates/services/src/sesame_deletions/plan/tests.rs',
  'crates/common/src/lib.rs',
  'crates/common/src/ipc.rs',
  'crates/email/src/message/delivery.rs',
  'crates/email/src/sieve/ingest.rs',
  'crates/smtp/src/outbound/local.rs',
  'crates/smtp/src/queue/mod.rs',
  'crates/smtp/src/reporting/mdn.rs',
  'crates/smtp/src/queue/manager.rs',
  'crates/smtp/src/queue/manager/retry.rs',
  'crates/smtp/src/queue/manager/retry/tests.rs',
  'crates/smtp/src/queue/spool.rs',
  'crates/common/src/cache/directory.rs',
  'crates/common/src/storage/encryption.rs',
  'crates/crypto/src/mime/entity.rs',
  'crates/common/src/manager/defaults.rs',
  'crates/directory/src/lib.rs',
  'crates/directory/src/backend/mod.rs',
  'crates/directory/src/backend/oidc/lookup.rs',
  'crates/directory/src/core/config.rs',
  'crates/directory/src/core/dispatch.rs',
  'crates/smtp/src/inbound/hooks/client.rs',
  'crates/smtp/src/inbound/hooks/message.rs',
  'crates/smtp/src/inbound/auth_results.rs',
  'crates/smtp/src/inbound/data.rs',
  'crates/smtp/src/inbound/mod.rs',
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

test('queue retry allows only the reviewed engine files', () => {
  const paths = [
    'crates/common/src/ipc.rs',
    'crates/smtp/src/queue/manager.rs',
    'crates/smtp/src/queue/spool.rs',
    'crates/smtp/src/queue/manager/retry.rs',
    'crates/smtp/src/queue/manager/retry/tests.rs',
  ]
  for (const path of paths) {
    assert.equal(isAllowedPath(path), true, path)
    assert.equal(isAllowedPath(path + '.bak'), false, path)
    assert.equal(isAllowedPath(path + '/other.rs'), false, path)
  }
  for (const path of [
    'crates/common/src/ipc/subscribers.rs',
    'crates/smtp/src/queue/lease.rs',
    'crates/smtp/src/queue/spool/other.rs',
    'crates/smtp/src/queue/manager/retry/other.rs',
    'crates/jmap/src/registry/mapping/queued_message.rs',
    'crates/registry/src/schema/enums.rs',
  ]) assert.equal(isAllowedPath(path), false, path)
})

test('mail deletion allows only the reviewed engine files', () => {
  for (const path of [
    'crates/services/Cargo.toml',
    'crates/services/src/lib.rs',
    'crates/services/src/sesame_deletions.rs',
    'crates/services/src/sesame_deletions/plan.rs',
    'crates/services/src/sesame_deletions/plan/tests.rs',
    'crates/email/src/message/delivery.rs',
    'crates/email/src/sieve/ingest.rs',
    'crates/smtp/src/outbound/local.rs',
    'crates/smtp/src/queue/mod.rs',
    'crates/smtp/src/reporting/mdn.rs',
  ]) {
    assert.equal(isAllowedPath(path), true, path)
    assert.equal(isAllowedPath(path + '.bak'), false, path)
  }
  for (const path of [
    'Cargo.toml',
    'crates/services/src/task_manager/tasks/destroy_account.rs',
    'crates/services/src/task_manager/tasks/maintenance.rs',
    'crates/jmap/src/registry/set.rs',
    'crates/store/src/write/key.rs',
  ]) assert.equal(isAllowedPath(path), false, path)
})

test('the only lock file changes let services use the directory crate and update serde_json', () => {
  const changed = execFileSync('git', ['diff', '--unified=0', baseCommit, '--', 'Cargo.lock', 'crates/services/Cargo.toml'], { cwd: root, encoding: 'utf8' })
    .split('\n')
    .filter((line) => /^[+-](?![+-]{2} )/.test(line))
  assert.deepEqual(changed, [
    '-version = "1.0.154"',
    '+version = "1.0.157"',
    '-checksum = "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6"',
    '+checksum = "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc"',
    '+ "directory",',
    '+directory = { path = "../directory" }',
  ])
})

test('fork diff stays strictly inside the approved touchpoints', () => {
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

export const spamRulesSha256 = '206c77a5092ea887d27dee286d9c32029ef128594fe84e342e9b197644b03032'
const spamRulesImagePath = '/usr/share/sesame-mail/spam-filter/spam-filter-rules.json.gz'

export function spamRulesProblems({ dockerfile, rules, provision }) {
  const problems = []
  if (createHash('sha256').update(rules).digest('hex') !== spamRulesSha256) {
    problems.push('resources/spam-filter/spam-filter-rules.json.gz is not the pinned release')
  }
  const runtime = dockerfile.slice(dockerfile.lastIndexOf('\nFROM '))
  if (!/^COPY resources\/spam-filter\/ \/usr\/share\/sesame-mail\/spam-filter\/$/m.test(runtime)) {
    problems.push('the engine image does not copy the pinned spam rules')
  }
  const check = `RUN echo "${spamRulesSha256}  ${spamRulesImagePath}" | sha256sum -c -`
  if (!runtime.split('\n').includes(check)) problems.push('the image build does not check the spam rules hash')
  if (!provision.includes(`'file://${spamRulesImagePath}'`)) problems.push('setup does not point the rules URL at the copy in the image')
  if (/spamFilterRulesUrl:\s*['"]https?:/.test(provision)) problems.push('setup downloads the spam rules')
  return problems
}

function spamRulesSources() {
  return {
    dockerfile: readFileSync(join(root, 'Dockerfile'), 'utf8'),
    rules: readFileSync(join(root, 'resources', 'spam-filter', 'spam-filter-rules.json.gz')),
    provision: readFileSync(join(root, 'deploy', 'compose', 'provision.mjs'), 'utf8'),
  }
}

test('the image ships the pinned spam rules, checks their hash and setup reads them from disk', () => {
  assert.deepEqual(spamRulesProblems(spamRulesSources()), [])
  const rules = gunzipSync(spamRulesSources().rules).toString('utf8')
  const parsed = JSON.parse(rules)
  assert.equal(parsed.SpamRule.length, 68)
  assert.equal(parsed.HttpLookup.length, 4)
})

test('the spam rules check catches a changed file, a missing hash check and a download URL', () => {
  const sources = spamRulesSources()
  const changed = Buffer.concat([sources.rules, Buffer.from([0])])
  assert.ok(spamRulesProblems({ ...sources, rules: changed }).includes('resources/spam-filter/spam-filter-rules.json.gz is not the pinned release'))
  const unchecked = sources.dockerfile.replace(/\nRUN echo "[0-9a-f]{64}  \S+" \| sha256sum -c -/, '')
  assert.ok(spamRulesProblems({ ...sources, dockerfile: unchecked }).includes('the image build does not check the spam rules hash'))
  const otherHash = sources.dockerfile.replace(spamRulesSha256, '0'.repeat(64))
  assert.ok(spamRulesProblems({ ...sources, dockerfile: otherHash }).includes('the image build does not check the spam rules hash'))
  const builderOnly = sources.dockerfile.replace(/\nCOPY resources\/spam-filter\/ \S+/, '').replace('FROM --platform=$BUILDPLATFORM chef AS planner', 'FROM --platform=$BUILDPLATFORM chef AS planner\nCOPY resources/spam-filter/ /usr/share/sesame-mail/spam-filter/')
  assert.ok(spamRulesProblems({ ...sources, dockerfile: builderOnly }).includes('the engine image does not copy the pinned spam rules'))
  const remote = sources.provision.replace(/'file:\/\/\/usr\/share\/sesame-mail\/spam-filter\/spam-filter-rules\.json\.gz'/, "'https://github.com/stalwartlabs/spam-filter/releases/latest/download/spam-filter-rules.json.gz'")
  assert.ok(spamRulesProblems({ ...sources, provision: remote }).includes('setup does not point the rules URL at the copy in the image'))
  const inline = `${sources.provision}\nconst spam = { spamFilterRulesUrl: 'https://example.test/rules.json.gz' }`
  assert.ok(spamRulesProblems({ ...sources, provision: inline }).includes('setup downloads the spam rules'))
})

test('the engine adds no web admin that it would download at first start', () => {
  const defaults = readFileSync(join(root, 'crates', 'common', 'src', 'manager', 'defaults.rs'), 'utf8')
  assert.doesNotMatch(defaults, /ObjectType::Application|webui\.zip/)
})

function workflowFiles() {
  const dir = join(root, '.github', 'workflows')
  return readdirSync(dir).map((name) => ({ name, text: readFileSync(join(dir, name), 'utf8') }))
}

function featureLists(text) {
  const lists = []
  for (const match of text.matchAll(/(?:--features|(?<=\s)-F)(?:\s+|=)("([^"]*)"|'([^']*)'|(\S+))/g)) {
    lists.push((match[2] ?? match[3] ?? match[4]).split(/[\s,]+/).filter(Boolean))
  }
  for (const match of text.matchAll(/--all-features\b/g)) lists.push(['--all-features', match[0]])
  return lists
}

export function featureProblems(source, text) {
  const problems = []
  for (const list of featureLists(text)) {
    for (const forbidden of ['enterprise', 'exchange', '--all-features']) {
      if (list.includes(forbidden)) problems.push(`${source} enables ${forbidden}: ${list.join(' ')}`)
    }
  }
  return problems
}

export function cargoProblems(source, text) {
  const problems = []
  for (const line of text.split('\n')) {
    if (/\bcargo\s+(?:\+\S+\s+)?(build|test|check|clippy|run|nextest|chef\s+cook)\b/.test(line) && !line.includes('--no-default-features')) {
      problems.push(`${source} runs cargo without --no-default-features: ${line.trim()}`)
    }
  }
  return problems
}

export function composeServices(text) {
  const lines = text.split('\n')
  const start = lines.findIndex((line) => line === 'services:')
  const services = new Map()
  let current
  for (const line of lines.slice(start + 1)) {
    if (/^\s*#/.test(line)) continue
    if (/^\S/.test(line)) break
    const name = /^  ([A-Za-z0-9_-]+):\s*$/.exec(line)
    if (name) {
      current = name[1]
      services.set(current, [])
    } else if (current) {
      services.get(current).push(line)
    }
  }
  return new Map([...services].map(([name, body]) => [name, body.join('\n')]))
}

export function composeProblems(text) {
  const problems = []
  const services = composeServices(text)
  if (services.size === 0) problems.push('compose.yaml declares no services')
  for (const [name, body] of services) {
    if (!/^    mem_limit:\s*\S+/m.test(body)) problems.push(`${name} has no mem_limit`)
    if (!/^    pids_limit:\s*\d+/m.test(body)) problems.push(`${name} has no pids_limit`)
    const image = /^    image:\s*(\S+)/m.exec(body)?.[1]
    if (image && !image.startsWith('${') && !/@sha256:[0-9a-f]{64}$/.test(image)) {
      problems.push(`${name} image is not pinned by digest: ${image}`)
    }
  }
  for (const [name, body] of services) {
    if (/^    entrypoint:/m.test(body) && /^    <<: \*engine-image/m.test(body) && !/^      disable: true/m.test(body)) {
      problems.push(`${name} replaces the engine command but keeps the engine healthcheck`)
    }
  }
  const postgres = services.get('postgres') ?? ''
  if (!/image:\s*postgres:18[^@\s]*@sha256:[0-9a-f]{64}/.test(postgres)) problems.push('postgres is not Postgres 18 pinned by digest')
  const engine = services.get('mail-engine') ?? ''
  if (!/^      SESAME_MTA_HOOK_OMIT_BODY:\s*"?true"?\s*$/m.test(engine)) problems.push('mail-engine lost the hook body floor')
  const retention = services.get('mail-log-retention') ?? ''
  if (!/^    entrypoint: \["\/bin\/sh", "-c", "while true; do find \/var\/log\/sesame-mail -type f -mtime \+\$\{SESAME_MAIL_LOG_DAYS:-90\} -delete; sleep 3600; done"\]\s*$/m.test(retention)) {
    problems.push('mail-log-retention no longer deletes engine logs after SESAME_MAIL_LOG_DAYS, 90 by default')
  }
  if (/STALWART_RECOVERY_ADMIN/.test(engine)) problems.push('mail-engine carries an administrator credential')
  if (!/\.\/config\.json:\/etc\/stalwart\/config\.json:ro/.test(engine)) problems.push('mail-engine does not mount config.json read-only')
  return problems
}

test('the only workflow is the Sesame one and it never builds enterprise or exchange code', () => {
  const workflows = workflowFiles()
  assert.deepEqual(workflows.map(({ name }) => name), ['sesame-ci.yml'])
  const problems = [
    ...featureProblems('Dockerfile', readFileSync(join(root, 'Dockerfile'), 'utf8')),
    ...workflows.flatMap(({ name, text }) => [...featureProblems(name, text), ...cargoProblems(name, text)]),
  ]
  assert.deepEqual(problems, [])
})

test('every compose service has memory and process limits, pinned images and the hook body floor', () => {
  const compose = readFileSync(join(root, 'deploy', 'compose', 'compose.yaml'), 'utf8')
  assert.deepEqual(composeProblems(compose), [])
})

test('the boundary checks catch the changes they exist to stop', () => {
  assert.equal(featureProblems('w', 'cargo build --no-default-features --features "postgres enterprise"').length, 1)
  assert.equal(featureProblems('w', 'cargo test --no-default-features --features=sqlite,exchange').length, 1)
  assert.equal(featureProblems('w', 'cargo test --all-features').length, 1)
  assert.deepEqual(featureProblems('w', 'cargo test --no-default-features --features "sqlite postgres"'), [])
  assert.equal(cargoProblems('w', '      - run: cargo test -p smtp').length, 1)
  assert.deepEqual(cargoProblems('w', '      - run: cargo test -p smtp --no-default-features'), [])
  assert.equal(cargoProblems('w', '      - run: cargo +stable clippy -p smtp').length, 1)
  assert.equal(featureProblems('w', 'cargo test --no-default-features -F postgres,enterprise').length, 1)

  const compose = readFileSync(join(root, 'deploy', 'compose', 'compose.yaml'), 'utf8')
  const unpinned = compose.replace(/(image: postgres:18-alpine)@sha256:[0-9a-f]{64}/, '$1')
  assert.ok(composeProblems(unpinned).includes('postgres is not Postgres 18 pinned by digest'))
  const unlimited = compose.replace(/\n    mem_limit: 2g/, '')
  assert.ok(composeProblems(unlimited).includes('mail-engine has no mem_limit'))
  const noPids = compose.replace(/(mail-log-retention:[\s\S]*?)\n    pids_limit: \d+/, '$1')
  assert.ok(composeProblems(noPids).includes('mail-log-retention has no pids_limit'))
  const fullBody = compose.replace(/SESAME_MTA_HOOK_OMIT_BODY: "true"/, 'SESAME_MTA_HOOK_OMIT_BODY: "false"')
  assert.ok(composeProblems(fullBody).includes('mail-engine lost the hook body floor'))
  const commentedFloor = compose.replace(/      SESAME_MTA_HOOK_OMIT_BODY: "true"/, '      # SESAME_MTA_HOOK_OMIT_BODY: "true"')
  assert.ok(composeProblems(commentedFloor).includes('mail-engine lost the hook body floor'))
  const renamedFloor = compose.replace(/      SESAME_MTA_HOOK_OMIT_BODY: "true"/, '      OLD_SESAME_MTA_HOOK_OMIT_BODY: "true"')
  assert.ok(composeProblems(renamedFloor).includes('mail-engine lost the hook body floor'))
  const hiddenService = compose.replace(/\n  mail-setup:/, '\n# setup\n  mail-setup:').replace(/(  mail-provision:[\s\S]*?)\n    mem_limit: \S+/, '$1')
  assert.ok(composeProblems(hiddenService).includes('mail-provision has no mem_limit'))
  for (const retention of [compose.replace(':-90}', ':-3650}'), compose.replace(' -delete;', ';')]) {
    assert.ok(composeProblems(retention).includes('mail-log-retention no longer deletes engine logs after SESAME_MAIL_LOG_DAYS, 90 by default'))
  }
  const inherited = compose.replace(/\n    healthcheck:\n      disable: true/, '')
  assert.ok(composeProblems(inherited).includes('mail-log-retention replaces the engine command but keeps the engine healthcheck'))
  const admin = compose.replace(/(  mail-engine:\n)/, '$1    environment:\n      STALWART_RECOVERY_ADMIN: admin:x\n')
  assert.ok(composeProblems(admin).includes('mail-engine carries an administrator credential'))
})
