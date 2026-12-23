import assert from 'node:assert/strict'
import { realpathSync } from 'node:fs'

export function checkHost({ networks, services, volumes }, project, root) {
  assert.deepEqual(Object.keys(networks).sort(), ['default', 'identity', 'public'])
  for (const network of Object.values(networks)) assert.ok(network.internal === true && !network.external)
  for (const entries of [networks, volumes]) {
    for (const [key, resource] of Object.entries(entries)) {
      assert.ok(!resource.external && resource.name === project + '_' + key)
    }
  }
  for (const volume of Object.values(volumes)) assert.ok(!volume.driver && !volume.driver_opts)
  for (const [name, service] of Object.entries(services)) {
    assert.ok(!service.ports?.length && !service.privileged && !service.build)
    for (const mount of service.volumes ?? []) {
      if (mount.type === 'bind') assert.ok(mount.read_only && realpathSync(mount.source).startsWith(root + '/'))
      else assert.ok(mount.type === 'volume' && Object.hasOwn(volumes, mount.source))
    }
    assert.equal(service.network_mode, name === 'mail-engine' ? 'service:accounts' : undefined)
  }
  assert.equal(services.accounts.environment.SESAME_REGISTRATION_MODE, 'invite')
  assert.ok(!services.accounts.environment.SESAME_SMTP_ADDR)
  assert.equal(services['mail-provision'].environment.SESAME_SMTP_RELAY_HOST, 'outbound.invalid')
}
