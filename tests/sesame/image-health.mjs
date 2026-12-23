import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { setTimeout as wait } from 'node:timers/promises'

const image = process.env.SESAME_MAIL_ENGINE_IMAGE
assert.ok(image)

function docker(...args) {
  const result = spawnSync('docker', args, { encoding: 'utf8', timeout: 15000 })
  assert.equal(result.status, 0)
  return result.stdout.trim()
}

const check = JSON.parse(docker('image', 'inspect', '-f', '{{json .Config.Healthcheck.Test}}', image))
assert.equal(check[0], 'CMD-SHELL')
for (const port of ['', '55489']) {
  const options = port ? ['-e', 'STALWART_RECOVERY_MODE_PORT=' + port] : []
  const id = docker('run', '-d', '--pull', 'never', '--network', 'none', '--read-only', '--tmpfs', '/tmp',
    ...options, image, '--config', '/etc/stalwart/absent.json')
  try {
    function probe(...env) {
      return spawnSync('docker', ['exec', ...env, id, 'sh', '-c', check[1]], { timeout: 8000 }).status
    }
    for (let i = 0; i < 50; i++) {
      if (probe('-e', 'STALWART_RECOVERY_MODE=1') === 0) break
      await wait(200)
    }
    for (const mode of ['1', 'true', 'True', 'TRUE', 'tRuE']) {
      assert.equal(probe('-e', 'STALWART_RECOVERY_MODE=' + mode), 0, 'Setup probe must reach its listener for ' + mode)
    }
    assert.equal(probe(), 1, 'An unconfigured engine must not report a healthy Mail service')
    for (const mode of ['0', 'false', 'yes', 'true ']) {
      assert.equal(probe('-e', 'STALWART_RECOVERY_MODE=' + mode), 1)
    }
    assert.equal(probe('-e', 'STALWART_RECOVERY_MODE=1', '-e', 'STALWART_RECOVERY_MODE_PORT=1'), 1)
    console.log('The setup listener only satisfies the explicit recovery probe on port ' + (port || '8080'))
  } finally {
    docker('rm', '-fv', id)
  }
}
