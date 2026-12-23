import test from 'node:test'
import assert from 'node:assert/strict'
import { checkHost } from './host-policy.mjs'

const model = () => ({
  networks: Object.fromEntries(['default', 'identity', 'public'].map(name =>
    [name, { internal: true, name: 'lab_' + name }])),
  volumes: { mail: { name: 'lab_mail' } },
  services: {
    accounts: { environment: { SESAME_REGISTRATION_MODE: 'invite' } },
    'mail-engine': { network_mode: 'service:accounts' },
    'mail-provision': { environment: { SESAME_SMTP_RELAY_HOST: 'outbound.invalid' } },
    edge: { networks: { public: {}, identity: {} } },
  },
})

test('the isolated model is accepted', () => checkHost(model(), 'lab', '/lab'))
for (const [name, change] of Object.entries({
  'published port': m => { m.services.edge.ports = [{ target: 443 }] },
  'host network': m => { m.services.accounts.network_mode = 'host' },
  'public network': m => { m.networks.public.internal = false },
  'external identity': m => { m.networks.identity.external = true },
  'missing network': m => { delete m.networks.public },
  'live sender': m => { m.services.accounts.environment.SESAME_SMTP_ADDR = 'smtp.invalid' },
  'unrestricted relay': m => { delete m.services['mail-provision'].environment.SESAME_SMTP_RELAY_HOST },
  'open registration': m => { m.services.accounts.environment.SESAME_REGISTRATION_MODE = 'public' },
  'external volume': m => { m.volumes = { mail: { external: true } } },
  'other project volume': m => { m.volumes = { mail: { name: 'other_mail' } } },
  'other project network': m => { m.networks.identity.name = 'other_network' },
  'foreign bind': m => { m.services.edge.volumes = [{ type: 'bind', source: '/tmp' }] },
})) {
  test('refuses ' + name, () => {
    const candidate = model()
    change(candidate)
    assert.throws(() => checkHost(candidate, 'lab', '/lab'))
  })
}
