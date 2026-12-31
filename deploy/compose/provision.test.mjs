import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { RegistryClient, SERVICE_DOMAIN, SPAM_RULES_URL, addSigningKeys, desiredObjects, provision, readSettings, useSigningKeys } from './provision.mjs';

const env = {
  SESAME_MAIL_ADMIN_URL: 'http://mail-setup:8080',
  SESAME_MAIL_SETUP_PASSWORD: 'fictional-setup-password',
  SESAME_MAIL_HOSTNAME: 'mail.example.test',
  SESAME_MAIL_PRIMARY_DOMAIN: 'example.test',
  SESAME_MAIL_ALLOWED_DOMAINS: 'alias.example.test',
  SESAME_MAIL_ORIGIN: 'https://mail-app.example.test',
  SESAME_OIDC_ISSUER: 'https://api.example.test',
  SESAME_MAIL_DIRECTORY_URL: 'https://api.example.test/',
  SESAME_MAIL_INTERNAL_SECRET: 'fictional-internal-secret-0123456789abcdef',
};

const singletons = new Set(['SystemSettings', 'Authentication', 'Http', 'Asn', 'SpamSettings', 'MtaStageRcpt', 'MtaOutboundStrategy']);
const immutableNames = new Set(['NetworkListener', 'MtaRoute', 'MtaTlsStrategy', 'SieveSystemScript']);
const singletonDefaults = { Asn: { '@type': 'Disabled' } };

function publicKeyOf({ privateKey: { secret } }) {
  return createPublicKey(secret).export({ type: 'spki', format: 'der' }).toString('base64');
}

function fakeEngine(seed = {}) {
  const store = new Map();
  let next = 1;
  for (const [type, objects] of Object.entries(seed)) {
    const ids = singletons.has(type) ? ['singleton'] : objects.map(() => `s${next++}`);
    store.set(type, new Map(objects.map((object, index) => [ids[index], structuredClone(object)])));
  }
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    if (url.endsWith('/jmap/session')) {
      return Response.json({ apiUrl: '/jmap', primaryAccounts: { 'urn:stalwart:jmap': 'admin-account' } });
    }
    const body = JSON.parse(init.body);
    const [[method, args]] = body.methodCalls;
    calls.push([method, args]);
    const [, type, verb] = /^x:([A-Za-z]+)\/(get|set)$/.exec(method);
    const objects = store.get(type) ?? new Map();
    store.set(type, objects);
    if (verb === 'get') {
      const visible = [...objects].filter(([id]) => (args.ids === null ? !singletons.has(type) : args.ids.includes(id)));
      return Response.json({
        methodResponses: [[method, { list: visible.map(([id, object]) => ({ id, ...object, ...(type === 'DkimSignature' ? { publicKey: publicKeyOf(object) } : {}) })) }, '0']],
      });
    }
    const result = { created: {}, updated: {}, destroyed: [], notUpdated: {} };
    for (const [key, object] of Object.entries(args.create ?? {})) {
      if (type === 'DkimSignature' && 'publicKey' in object) {
        result.notCreated = { [key]: { type: 'invalidPatch', description: 'Cannot modify server set property' } };
        continue;
      }
      const id = singletons.has(type) ? 'singleton' : `n${next++}`;
      objects.set(id, { ...objects.get(id), ...structuredClone(object) });
      result.created[key] = { id };
    }
    for (const [id, patch] of Object.entries(args.update ?? {})) {
      if (!objects.has(id) && !(singletons.has(type) && id === 'singleton')) {
        result.notUpdated[id] = { type: 'notFound' };
      } else if (immutableNames.has(type) && 'name' in patch) {
        result.notUpdated[id] = { type: 'invalidPatch', description: 'Cannot modify read-only property' };
      } else {
        const current = objects.get(id);
        const replaced = current && patch['@type'] && patch['@type'] !== current['@type'];
        const merged = { ...(replaced ? {} : current), ...structuredClone(patch) };
        const storesNothing = !current && singletonDefaults[type] && JSON.stringify(merged) === JSON.stringify(singletonDefaults[type]);
        if (!storesNothing) objects.set(id, merged);
        result.updated[id] = null;
      }
    }
    for (const id of args.destroy ?? []) {
      objects.delete(id);
      result.destroyed.push(id);
    }
    return Response.json({ methodResponses: [[method, result, '0']] });
  };
  const firstNormalStart = () => {
    const asn = store.get('Asn') ?? new Map();
    store.set('Asn', asn);
    if (!asn.has('singleton')) asn.set('singleton', { '@type': 'Resource', asnUrls: { 'https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn-ipv4.csv': true } });
  };
  return { store, calls, fetchImpl, firstNormalStart, list: (type) => [...(store.get(type) ?? new Map()).values()] };
}

const upstreamDefaults = {
  NetworkListener: ['smtp', 'submissions', 'imaps', 'pop3s', 'sieve', 'https', 'http'].map((name) => ({ name })),
  MtaRoute: [
    { '@type': 'Mx', name: 'mx' },
    { '@type': 'Local', name: 'local' },
  ],
  Application: [{ enable: true, resourceUrl: 'https://github.com/stalwartlabs/webui/releases/download/v2/webui.zip' }],
  Asn: [{ '@type': 'Resource' }],
  Http: [{ usePermissiveCors: false }],
  Authentication: [{}],
  SystemSettings: [{ defaultHostname: 'localhost' }],
};

test('settings stop on a missing or unsafe value', () => {
  assert.deepEqual(readSettings(env).problems, []);
  const missing = readSettings({ ...env, SESAME_OIDC_ISSUER: '', SESAME_MAIL_INTERNAL_SECRET: 'short' }).problems;
  assert.ok(missing.includes('SESAME_OIDC_ISSUER is not set'));
  assert.ok(missing.some((problem) => problem.includes('at least 32 characters')));
  const plain = readSettings({ ...env, SESAME_MAIL_DIRECTORY_URL: 'http://api.example.test' }).problems;
  assert.ok(plain.includes('SESAME_MAIL_DIRECTORY_URL must use https'));
  const loopback = readSettings({ ...env, SESAME_MAIL_DIRECTORY_URL: 'http://127.0.0.1:8787' }).problems;
  assert.deepEqual(loopback, []);
  const credentials = readSettings({ ...env, SESAME_MAIL_ORIGIN: 'https://user:pass@mail.example.test' }).problems;
  assert.ok(credentials.some((problem) => problem.startsWith('SESAME_MAIL_ORIGIN must not carry')));
  const chatty = readSettings({ ...env, SESAME_MAIL_LOG_LEVEL: 'debug' }).problems;
  assert.ok(chatty.includes('SESAME_MAIL_LOG_LEVEL must be error, warn or info'));
  const domain = readSettings({ ...env, SESAME_MAIL_PRIMARY_DOMAIN: 'not a domain' }).problems;
  assert.ok(domain.includes('not a domain is not a domain name'));
});

test('the engine checks mail through the account server and allows only the Mail origin', () => {
  const { settings } = readSettings(env);
  const desired = desiredObjects(settings);
  assert.equal(desired.hook.url, 'https://api.example.test/v1/internal/mail/mta-hook');
  assert.equal(desired.hook.httpHeaders['X-Sesame-Mail-Secret'], env.SESAME_MAIL_INTERNAL_SECRET);
  assert.equal(desired.hook.httpHeaders['X-Sesame-Omit-Body'], 'true');
  assert.equal(desired.hook.tempFailOnError, true);
  assert.deepEqual(desired.hook.stages, { mail: true, rcpt: true, data: true });
  assert.equal(desired.http.usePermissiveCors, false);
  assert.equal(desired.http.responseHeaders['Access-Control-Allow-Origin'], 'https://mail-app.example.test');
  assert.equal(desired.directory.issuerUrl, 'https://api.example.test');
  assert.deepEqual(desired.directory.acceptedAudiences, { 'sesame-mail': true });
  assert.equal(desired.directory.skipAudienceValidation, false);
  assert.equal(desired.directory.unscopedTokens, 'interoperable');
  assert.equal(desired.directory.claimUsername, 'preferred_username');
  assert.equal(desired.directory.usernameDomain, 'example.test');
  assert.deepEqual(desired.asn, { '@type': 'Disabled' });
  assert.equal(desired.tracer.rotate, 'daily');
  assert.equal(desired.tracer.path, '/var/log/sesame-mail');
  assert.deepEqual(
    desired.listeners.map((listener) => listener.name),
    ['smtp', 'submissions', 'submission', 'imaps', 'https'],
  );
  const moved = desiredObjects(readSettings({ ...env, SESAME_MAIL_SMTP_PORT: '2525', SESAME_MAIL_LISTEN_ADDRESS: '127.0.0.1' }).settings);
  assert.deepEqual(moved.listeners.find((listener) => listener.name === 'smtp').bind, { '127.0.0.1:25': true });
  assert.deepEqual(desired.domains.map((domain) => domain.name), ['example.test', 'alias.example.test']);
  assert.ok(desired.domains.every((domain) => domain.dkimManagement['@type'] === 'Automatic'));
});

test('a fresh engine keeps ASN downloads off after its first normal start', async () => {
  const engine = fakeEngine({ Application: upstreamDefaults.Application });
  const { settings } = readSettings(env);
  const client = new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl });
  await provision(client, settings, () => {});
  engine.firstNormalStart();
  assert.deepEqual(engine.list('Asn'), [{ '@type': 'Disabled' }]);
});

test('a fresh engine reads the spam rules from the copy in the image', async () => {
  const engine = fakeEngine();
  const { settings } = readSettings(env);
  await provision(new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl }), settings, () => {});
  assert.equal(SPAM_RULES_URL, 'file:///usr/share/sesame-mail/spam-filter/spam-filter-rules.json.gz');
  assert.deepEqual(engine.list('SpamSettings'), [{ spamFilterRulesUrl: SPAM_RULES_URL }]);
});

test('setup moves the spam rules URL before any other change, so a setup that stops partway downloads nothing', async () => {
  const engine = fakeEngine();
  const { settings } = readSettings(env);
  await provision(new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl }), settings, () => {});
  const firstSet = engine.calls.find(([method]) => method.endsWith('/set'));
  assert.equal(firstSet[0], 'x:SpamSettings/set');
});

test('an engine that loaded rules from GitHub keeps them and moves to the copy in the image', async () => {
  const rules = [{ name: 'FICTIONAL_RULE', enable: true }, { name: 'OTHER_FICTIONAL_RULE', enable: false }];
  const engine = fakeEngine({
    SpamSettings: [{ enable: true, scoreSpam: 5, spamFilterRulesUrl: 'https://github.com/stalwartlabs/spam-filter/releases/latest/download/spam-filter-rules.json.gz' }],
    SpamRule: rules,
  });
  const { settings } = readSettings(env);
  await provision(new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl }), settings, () => {});
  assert.deepEqual(engine.list('SpamSettings'), [{ enable: true, scoreSpam: 5, spamFilterRulesUrl: SPAM_RULES_URL }]);
  assert.deepEqual(engine.list('SpamRule'), rules);
  assert.ok(engine.calls.every(([method]) => !method.startsWith('x:SpamRule/')));
});

test('setup replaces the upstream defaults and a second run changes nothing', async () => {
  const engine = fakeEngine(upstreamDefaults);
  const { settings } = readSettings(env);
  const client = new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl });
  await provision(client, settings, () => {});

  assert.deepEqual(
    engine.list('NetworkListener').map((listener) => listener.name).sort(),
    ['https', 'imaps', 'smtp', 'submission', 'submissions'],
  );
  assert.ok(engine.list('Application').every((application) => application.enable === false));
  assert.deepEqual(engine.list('Asn'), [{ '@type': 'Disabled' }]);
  assert.equal(engine.list('Directory').length, 1);
  const [authentication] = engine.list('Authentication');
  assert.equal(authentication.directoryId, [...engine.store.get('Directory').keys()][0]);
  assert.equal(engine.list('MtaHook').length, 1);
  assert.equal(engine.list('Domain').length, 2);
  const [system] = engine.list('SystemSettings');
  assert.equal(system.defaultHostname, 'mail.example.test');
  assert.deepEqual(engine.list('SpamSettings'), [{ spamFilterRulesUrl: SPAM_RULES_URL }]);
  assert.equal(system.defaultDomainId, [...engine.store.get('Domain').keys()][0]);

  const snapshot = JSON.stringify([...engine.store].map(([type, objects]) => [type, [...objects]]));
  const creates = engine.calls.filter(([method, args]) => method.endsWith('/set') && args.create).length;
  await provision(client, settings, () => {});
  const after = JSON.stringify([...engine.store].map(([type, objects]) => [type, [...objects]]));
  assert.equal(after, snapshot);
  assert.equal(engine.calls.filter(([method, args]) => method.endsWith('/set') && args.create).length, creates);
});

test('a relay host replaces direct MX delivery and a stale hook is removed', async () => {
  const engine = fakeEngine({
    ...upstreamDefaults,
    MtaHook: [{ url: 'https://old.example.test/hook' }],
  });
  const { settings } = readSettings({ ...env, SESAME_SMTP_RELAY_HOST: 'relay.example.test' });
  const client = new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl });
  await provision(client, settings, () => {});
  const mx = engine.list('MtaRoute').find((route) => route.name === 'mx');
  assert.equal(mx['@type'], 'Relay');
  assert.equal(mx.host, 'relay.example.test');
  assert.equal(mx.port, 587);
  assert.deepEqual(engine.list('MtaHook').map((hook) => hook.url), ['https://api.example.test/v1/internal/mail/mta-hook']);
});

test('a refused change stops setup with the engine reason', async () => {
  const engine = fakeEngine(upstreamDefaults);
  const fetchImpl = async (url, init) => {
    if (init?.body?.includes('x:Domain/set')) {
      return Response.json({
        methodResponses: [['x:Domain/set', { notCreated: { new: { type: 'invalidProperties', description: 'name' } } }, '0']],
      });
    }
    return engine.fetchImpl(url, init);
  };
  const { settings } = readSettings(env);
  await assert.rejects(
    provision(new RegistryClient({ ...settings, fetchImpl }), settings, () => {}),
    /x:Domain\/set was refused\. new: invalidProperties name/,
  );
});

const serviceEnv = {
  ...env,
  SESAME_MAIL_SERVICE_HOST: 'old-mail.example.test',
  SESAME_MAIL_SERVICE_ADDRESSES: 'Support@example.test, billing@example.test',
};

test('service addresses need a host and a name on a served domain', () => {
  assert.deepEqual(readSettings(serviceEnv).problems, []);
  assert.deepEqual(readSettings(serviceEnv).settings.serviceAddresses, ['support@example.test', 'billing@example.test']);
  for (const [change, expected] of [
    [{ SESAME_MAIL_SERVICE_HOST: '' }, 'must be set together'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: '' }, 'must be set together'],
    [{ SESAME_MAIL_SERVICE_HOST: 'old mail' }, 'is not a host name'],
    [{ SESAME_MAIL_SERVICE_PORT: '0' }, 'is not a port'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: 'support@other.example' }, 'outside the served domains'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: '@example.test' }, 'outside the served domains'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: '*@example.test' }, 'outside the served domains'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: 'a"b@example.test' }, 'outside the served domains'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: 'support@example.test@example.test' }, 'outside the served domains'],
    [{ SESAME_MAIL_SERVICE_ADDRESSES: 'support@example.test,support@alias.example.test' }, 'repeats a name'],
  ]) {
    const { problems } = readSettings({ ...serviceEnv, ...change });
    assert.ok(problems.some((problem) => problem.includes(expected)), `${JSON.stringify(change)} gave ${JSON.stringify(problems)}`);
  }
});

test('only signed-in senders reach the service host and its certificate is always checked', async () => {
  const engine = fakeEngine(upstreamDefaults);
  const { settings } = readSettings(serviceEnv);
  const client = new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl });
  await provision(client, settings, () => {});
  const [recipient] = engine.list('MtaStageRcpt');
  assert.deepEqual(recipient, {
    script: { match: { 0: { if: '!is_empty(authenticated_as)', then: "'service-mail'" } }, else: 'false' },
  });
  const [script] = engine.list('SieveSystemScript');
  assert.equal(script.isActive, true);
  assert.ok(script.contents.includes('envelope :is "to" ["support@example.test", "billing@example.test"]'));
  assert.ok(script.contents.includes(`set "envelope.to" "\${1}@${SERVICE_DOMAIN}"`));
  const route = engine.list('MtaRoute').find((item) => item.name === 'service-mail');
  assert.equal(route['@type'], 'Relay');
  assert.equal(route.host, 'old-mail.example.test');
  assert.equal(route.port, 25);
  assert.equal(route.allowInvalidCerts, false);
  const tls = engine.list('MtaTlsStrategy').find((item) => item.name === 'service-mail');
  assert.equal(tls.startTls, 'require');
  assert.equal(tls.allowInvalidCerts, false);
  const [strategy] = engine.list('MtaOutboundStrategy');
  for (const expression of [strategy.route, strategy.tls]) {
    assert.deepEqual(expression.match[0], { if: `rcpt_domain == '${SERVICE_DOMAIN}'`, then: "'service-mail'" });
  }
  assert.deepEqual(strategy.route.match[1], { if: 'is_local_domain(rcpt_domain)', then: "'local'" });
  assert.equal(strategy.route.else, "'mx'");
  assert.equal(strategy.tls.else, "'default'");

  const contents = () => JSON.stringify([...engine.store].map(([type, objects]) => [type, [...objects]]));
  const before = contents();
  await provision(client, settings, () => {});
  assert.equal(contents(), before);
});

test('removing the service host restores the engine routing before it deletes the route', async () => {
  const engine = fakeEngine(upstreamDefaults);
  const { settings } = readSettings(serviceEnv);
  await provision(new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl }), settings, () => {});
  engine.calls.length = 0;
  const { settings: plain } = readSettings(env);
  await provision(new RegistryClient({ ...plain, fetchImpl: engine.fetchImpl }), plain, () => {});
  assert.deepEqual(engine.list('SieveSystemScript'), []);
  assert.deepEqual(engine.list('MtaTlsStrategy').map((strategy) => strategy.name).sort(), ['default', 'invalid-tls']);
  assert.deepEqual(engine.list('MtaRoute').map((route) => route.name).sort(), ['local', 'mx']);
  assert.deepEqual(engine.list('MtaStageRcpt'), [{ script: { match: {}, else: 'false' } }]);
  assert.deepEqual(engine.list('MtaOutboundStrategy'), [{
    route: { match: { 0: { if: 'is_local_domain(rcpt_domain)', then: "'local'" } }, else: "'mx'" },
    tls: { match: { 0: { if: "retry_num > 0 && last_error == 'tls'", then: "'invalid-tls'" } }, else: "'default'" },
  }]);
  const changes = engine.calls.filter(([method]) => method.endsWith('/set'));
  const reset = changes.findIndex(([method]) => method === 'x:MtaOutboundStrategy/set');
  const destroyed = changes.findIndex(([method, args]) => method === 'x:SieveSystemScript/set' && args.destroy);
  assert.ok(reset >= 0 && reset < destroyed);
});

test('setup without a service host leaves the engine routing alone', async () => {
  const engine = fakeEngine(upstreamDefaults);
  const { settings } = readSettings(env);
  await provision(new RegistryClient({ ...settings, fetchImpl: engine.fetchImpl }), settings, () => {});
  const touched = engine.calls.filter(([method]) => method.endsWith('/set')).map(([method]) => method);
  for (const type of ['MtaStageRcpt', 'MtaOutboundStrategy', 'MtaTlsStrategy', 'SieveSystemScript']) {
    assert.ok(!touched.includes(`x:${type}/set`), type);
  }
});

test('a fresh engine keeps its own TLS strategies beside the service one', async () => {
  const fresh = fakeEngine();
  const { settings } = readSettings(serviceEnv);
  await provision(new RegistryClient({ ...settings, fetchImpl: fresh.fetchImpl }), settings, () => {});
  const byName = (engine) => Object.fromEntries(engine.list('MtaTlsStrategy').map((item) => [item.name, item.allowInvalidCerts]));
  assert.deepEqual(byName(fresh), { 'invalid-tls': true, default: false, 'service-mail': false });

  const changed = fakeEngine({ MtaTlsStrategy: [{ name: 'default', allowInvalidCerts: false, tlsTimeout: 9000 }] });
  await provision(new RegistryClient({ ...settings, fetchImpl: changed.fetchImpl }), settings, () => {});
  assert.equal(changed.list('MtaTlsStrategy').find((item) => item.name === 'default').tlsTimeout, 9000);
});

function signingEngine() {
  const engine = fakeEngine({
    Domain: [{ name: 'example.test' }],
    DkimSignature: ['Dkim1Ed25519Sha256', 'Dkim1RsaSha256'].map((type) => ({
      '@type': type, domainId: 's1', selector: `old-${type}`, stage: 'active', canonicalization: 'relaxed/relaxed', privateKey: { '@type': 'Text', secret: generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) },
    })),
  });
  return { ...engine, client: new RegistryClient({ adminUrl: 'http://mail-setup:8080', adminPassword: 'fictional', fetchImpl: engine.fetchImpl }) };
}

test('new signing keys wait until their DNS records are in place, then replace the old ones', async () => {
  const { client, list } = signingEngine();
  const said = [];
  await addSigningKeys(client, (line) => said.push(line));
  assert.deepEqual(list('DkimSignature').map((key) => key.stage), ['active', 'active', 'pending', 'pending']);
  const added = list('DkimSignature').slice(2);
  assert.equal(said.length, 3);
  for (const key of added) {
    assert.equal(key.canonicalization, 'relaxed/relaxed');
    const type = key['@type'] === 'Dkim1RsaSha256' ? 'rsa' : 'ed25519';
    assert.equal(createPrivateKey(key.privateKey.secret).asymmetricKeyType, type);
    assert.ok(said.includes(`${key.selector}._domainkey.example.test  v=DKIM1; k=${type}; h=sha256; p=${publicKeyOf(key)}`), said.join('\n'));
  }
  assert.ok(!said.join().includes('PRIVATE KEY'));
  await assert.rejects(addSigningKeys(client), /already waiting/);

  said.length = 0;
  await useSigningKeys(client, (line) => said.push(line));
  assert.deepEqual(list('DkimSignature').map((key) => [key.selector, key.stage]), added.map((key) => [key.selector, 'active']));
  assert.ok(said.includes('Delete the DNS record old-Dkim1RsaSha256._domainkey.example.test.'));
  await assert.rejects(useSigningKeys(client), /No new signing keys/);
});
