const STALWART = 'urn:stalwart:jmap';
const CORE = 'urn:ietf:params:jmap:core';
const SECRETS = '/run/secrets/sesame-mail';
const SINGLETON = 'singleton';
export const SPAM_RULES_URL = 'file:///usr/share/sesame-mail/spam-filter/spam-filter-rules.json.gz';

export function readSettings(env = process.env) {
  const problems = [];
  const text = (name, fallback) => {
    const value = (env[name] ?? '').trim();
    if (value) return value;
    if (fallback !== undefined) return fallback;
    problems.push(`${name} is not set`);
    return '';
  };
  const origin = (name, { privateNetwork = false } = {}) => {
    const value = text(name);
    if (!value) return '';
    let url;
    try {
      url = new URL(value);
    } catch {
      problems.push(`${name} is not a URL`);
      return '';
    }
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (loopback || privateNetwork))) {
      problems.push(`${name} must use https`);
    }
    if (url.username || url.password || url.search || url.hash) {
      problems.push(`${name} must not carry credentials, a query or a fragment`);
    }
    return value.replace(/\/+$/, '');
  };
  const domainPattern = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

  const primaryDomain = text('SESAME_MAIL_PRIMARY_DOMAIN').toLowerCase();
  const extraDomains = text('SESAME_MAIL_ALLOWED_DOMAINS', '')
    .split(',')
    .map((domain) => domain.trim().toLowerCase())
    .filter(Boolean);
  const domains = [...new Set([primaryDomain, ...extraDomains].filter(Boolean))];
  for (const domain of domains) {
    if (!domainPattern.test(domain)) problems.push(`${domain} is not a domain name`);
  }

  const hostname = text('SESAME_MAIL_HOSTNAME').toLowerCase();
  if (hostname && !domainPattern.test(hostname)) problems.push('SESAME_MAIL_HOSTNAME is not a host name');

  const secret = text('SESAME_MAIL_INTERNAL_SECRET');
  if (secret && secret.length < 32) problems.push('SESAME_MAIL_INTERNAL_SECRET must be at least 32 characters');

  const clientId = text('SESAME_MAIL_OIDC_CLIENT_ID', 'sesame-mail');
  if (!/^[a-z0-9_-]{2,64}$/.test(clientId)) problems.push('SESAME_MAIL_OIDC_CLIENT_ID is not a client id');

  const logLevel = text('SESAME_MAIL_LOG_LEVEL', 'info');
  if (!['error', 'warn', 'info'].includes(logLevel)) {
    problems.push('SESAME_MAIL_LOG_LEVEL must be error, warn or info');
  }

  const proxyNetworks = text('SESAME_MAIL_PROXY_NETWORKS', '')
    .split(',')
    .map((network) => network.trim())
    .filter(Boolean);

  const relayHost = text('SESAME_SMTP_RELAY_HOST', '');
  const relayPort = Number(text('SESAME_SMTP_RELAY_PORT', '587'));
  if (relayHost && !(Number.isInteger(relayPort) && relayPort > 0 && relayPort < 65536)) {
    problems.push('SESAME_SMTP_RELAY_PORT is not a port');
  }

  const settings = {
    adminUrl: origin('SESAME_MAIL_ADMIN_URL', { privateNetwork: true }),
    adminPassword: text('SESAME_MAIL_SETUP_PASSWORD'),
    hostname,
    domains,
    primaryDomain,
    mailOrigin: origin('SESAME_MAIL_ORIGIN'),
    issuer: origin('SESAME_OIDC_ISSUER'),
    clientId,
    directoryUrl: origin('SESAME_MAIL_DIRECTORY_URL'),
    secret,
    logLevel,
    proxyNetworks,
    relayHost,
    relayPort,
    listenerAddress: text('SESAME_MAIL_LISTEN_ADDRESS', '[::]'),
    ports: {
      smtp: 25,
      submissions: Number(text('SESAME_MAIL_SUBMISSIONS_PORT', '465')),
      submission: Number(text('SESAME_MAIL_SUBMISSION_PORT', '587')),
      imaps: Number(text('SESAME_MAIL_IMAPS_PORT', '993')),
      https: Number(text('SESAME_MAIL_HTTPS_PORT', '443')),
      http: Number(text('SESAME_MAIL_HTTP_PORT', '0')),
    },
  };
  for (const [name, port] of Object.entries(settings.ports)) {
    if (!(Number.isInteger(port) && port >= 0 && port < 65536)) problems.push(`${name} port is not a port`);
  }
  return { settings, problems };
}

export function desiredObjects(settings) {
  const set = (values) => Object.fromEntries(values.map((value) => [value, true]));
  const listen = (port) => set([`${settings.listenerAddress}:${port}`]);
  const listeners = [
    { name: 'smtp', protocol: 'smtp', port: settings.ports.smtp, implicitTls: false },
    { name: 'submissions', protocol: 'smtp', port: settings.ports.submissions, implicitTls: true },
    { name: 'submission', protocol: 'smtp', port: settings.ports.submission, implicitTls: false },
    { name: 'imaps', protocol: 'imap', port: settings.ports.imaps, implicitTls: true },
    { name: 'https', protocol: 'http', port: settings.ports.https, implicitTls: true },
    { name: 'http', protocol: 'http', port: settings.ports.http, implicitTls: false, useTls: false },
  ]
    .filter((listener) => listener.port > 0)
    .map(({ port, useTls = true, ...listener }) => ({
      ...listener,
      bind: listen(port),
      useTls,
    }));

  const routes = [{ '@type': 'Local', name: 'local', description: 'Local delivery route' }];
  if (settings.relayHost) {
    routes.push({
      '@type': 'Relay',
      name: 'mx',
      description: 'Outbound relay',
      host: settings.relayHost,
      port: settings.relayPort,
      implicitTls: settings.relayPort === 465,
    });
  } else {
    routes.push({
      '@type': 'Mx',
      name: 'mx',
      description: 'MX delivery route',
      ipLookupStrategy: 'v4ThenV6',
      maxMultihomed: 2,
      maxMxHosts: 2,
    });
  }

  return {
    domains: settings.domains.map((name) => ({
      name,
      enable: true,
      certificateManagement: { '@type': 'Manual' },
      dkimManagement: { '@type': 'Automatic' },
      dnsManagement: { '@type': 'Manual' },
    })),
    certificate: {
      certificate: { '@type': 'File', filePath: `${SECRETS}/tls.crt` },
      privateKey: { '@type': 'File', filePath: `${SECRETS}/tls.key` },
    },
    directory: {
      '@type': 'Oidc',
      description: 'Sesame account server',
      issuerUrl: settings.issuer,
      claimUsername: 'preferred_username',
      usernameDomain: settings.primaryDomain,
      acceptedAudiences: set([settings.clientId]),
      skipAudienceValidation: false,
      unscopedTokens: 'interoperable',
    },
    hook: {
      url: `${settings.directoryUrl}/v1/internal/mail/mta-hook`,
      enable: { else: 'true' },
      stages: set(['mail', 'rcpt', 'data']),
      tempFailOnError: true,
      timeout: 10000,
      maxResponseSize: 1048576,
      httpAuth: { '@type': 'Unauthenticated' },
      httpHeaders: {
        'X-Sesame-Mail-Secret': settings.secret,
        'X-Sesame-Omit-Body': 'true',
      },
    },
    http: {
      usePermissiveCors: false,
      enableHsts: true,
      clientIpSource: settings.proxyNetworks.length > 0 ? 'xForwardedFor' : 'peer',
      responseHeaders: {
        'Access-Control-Allow-Origin': settings.mailOrigin,
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept',
        'Access-Control-Max-Age': '600',
        Vary: 'Origin',
      },
    },
    tracer: {
      '@type': 'Log',
      enable: true,
      ansi: false,
      level: settings.logLevel,
      path: '/var/log/sesame-mail',
      prefix: 'engine.log',
      rotate: 'daily',
    },
    listeners,
    routes,
    asn: { '@type': 'Disabled' },
    spam: { spamFilterRulesUrl: SPAM_RULES_URL },
    system: {
      defaultHostname: settings.hostname,
      proxyTrustedNetworks: set(settings.proxyNetworks),
    },
  };
}

export class RegistryClient {
  constructor({ adminUrl, adminPassword, fetchImpl = fetch }) {
    this.adminUrl = adminUrl;
    this.authorization = `Basic ${Buffer.from(`admin:${adminPassword}`).toString('base64')}`;
    this.fetch = fetchImpl;
  }

  async connect() {
    const response = await this.fetch(`${this.adminUrl}/jmap/session`, {
      headers: { Authorization: this.authorization },
    });
    if (!response.ok) throw new Error(`The engine refused the setup session with HTTP ${response.status}.`);
    const session = await response.json();
    this.apiUrl = new URL(session.apiUrl, this.adminUrl).toString();
    this.accountId = session.primaryAccounts?.[STALWART] ?? Object.keys(session.accounts ?? {})[0];
    if (!this.accountId) throw new Error('The engine session has no account for registry calls.');
  }

  async call(method, args) {
    const response = await this.fetch(this.apiUrl, {
      method: 'POST',
      headers: { Authorization: this.authorization, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        using: [CORE, STALWART],
        methodCalls: [[method, { accountId: this.accountId, ...args }, '0']],
      }),
    });
    if (!response.ok) throw new Error(`${method} failed with HTTP ${response.status}.`);
    const body = await response.json();
    const [name, result] = body.methodResponses?.[0] ?? [];
    if (name === 'error') throw new Error(`${method} failed: ${result.type} ${result.description ?? ''}`.trim());
    return result;
  }

  async all(type) {
    const result = await this.call(`x:${type}/get`, { ids: null });
    return result.list ?? [];
  }

  async set(type, args) {
    const result = await this.call(`x:${type}/set`, args);
    const failures = { ...result.notCreated, ...result.notUpdated, ...result.notDestroyed };
    const keys = Object.keys(failures);
    if (keys.length > 0) {
      const detail = keys.map((key) => `${key}: ${failures[key].type} ${failures[key].description ?? ''}`.trim());
      throw new Error(`x:${type}/set was refused. ${detail.join('; ')}`);
    }
    return result;
  }

  async upsert(type, match, desired, { immutable = [] } = {}) {
    const existing = (await this.all(type)).find(match);
    if (existing) {
      const patch = Object.fromEntries(Object.entries(desired).filter(([key]) => !immutable.includes(key)));
      await this.set(type, { update: { [existing.id]: patch } });
      return existing.id;
    }
    const result = await this.set(type, { create: { new: desired } });
    return result.created.new.id;
  }

  async updateSingleton(type, desired) {
    await this.set(type, { update: { [SINGLETON]: desired } });
  }
}

export async function provision(client, settings, log = console.log) {
  const desired = desiredObjects(settings);
  await client.connect();
  await client.updateSingleton('SpamSettings', desired.spam);

  const domainIds = {};
  for (const domain of desired.domains) {
    domainIds[domain.name] = await client.upsert('Domain', (item) => item.name === domain.name, domain);
    log(`Domain ${domain.name} is set.`);
  }

  const certificates = await client.all('Certificate');
  const certificateId = certificates[0]
    ? (await client.set('Certificate', { update: { [certificates[0].id]: desired.certificate } }), certificates[0].id)
    : (await client.set('Certificate', { create: { new: desired.certificate } })).created.new.id;
  log('The TLS certificate reads its files from the secrets folder.');

  await client.updateSingleton('SystemSettings', {
    ...desired.system,
    defaultDomainId: domainIds[settings.primaryDomain],
    defaultCertificateId: certificateId,
  });
  log(`The host name is ${settings.hostname}.`);

  const directoryId = await client.upsert(
    'Directory',
    (item) => item['@type'] === 'Oidc' && item.description === desired.directory.description,
    desired.directory,
  );
  await client.updateSingleton('Authentication', { directoryId });
  log(`Accounts come from ${settings.issuer}.`);

  await client.upsert('MtaHook', (item) => item.url === desired.hook.url, desired.hook);
  for (const hook of await client.all('MtaHook')) {
    if (hook.url !== desired.hook.url) await client.set('MtaHook', { destroy: [hook.id] });
  }
  log('The account server checks every message through the hook.');

  await client.updateSingleton('Http', desired.http);
  log(`The Mail client at ${settings.mailOrigin} may call the engine.`);

  await client.upsert('Tracer', (item) => item['@type'] === 'Log', desired.tracer);
  log('Logs rotate daily under /var/log/sesame-mail.');

  const wanted = new Set(desired.listeners.map((listener) => listener.name));
  for (const listener of desired.listeners) {
    await client.upsert('NetworkListener', (item) => item.name === listener.name, listener, { immutable: ['name'] });
  }
  for (const listener of await client.all('NetworkListener')) {
    if (!wanted.has(listener.name)) await client.set('NetworkListener', { destroy: [listener.id] });
  }
  log(`Listeners: ${[...wanted].join(', ')}.`);

  for (const route of desired.routes) {
    const existing = (await client.all('MtaRoute')).find((item) => item.name === route.name);
    if (existing && existing['@type'] !== route['@type']) {
      await client.set('MtaRoute', { destroy: [existing.id] });
    }
    await client.upsert('MtaRoute', (item) => item.name === route.name, route, { immutable: ['name'] });
  }
  log(settings.relayHost ? `Outbound mail goes through ${settings.relayHost}.` : 'Outbound mail goes to MX hosts.');

  await client.updateSingleton('Asn', { '@type': 'Resource', asnUrls: {}, geoUrls: {} });
  await client.updateSingleton('Asn', desired.asn);
  for (const application of await client.all('Application')) {
    if (application.enable) await client.set('Application', { update: { [application.id]: { enable: false } } });
  }
  log('The engine downloads no web admin and no address lists.');
  log('Spam rules load from the copy in the image.');

}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { settings, problems } = readSettings();
  if (problems.length > 0) {
    console.error(`Mail setup stopped.\n${problems.map((problem) => `- ${problem}`).join('\n')}`);
    process.exit(1);
  }
  const client = new RegistryClient(settings);
  let lastError;
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      await provision(client, settings);
      lastError = undefined;
      break;
    } catch (error) {
      lastError = error;
      if (!/fetch failed|ECONNREFUSED/.test(String(error?.message ?? error) + String(error?.cause ?? ''))) break;
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
  if (lastError) {
    console.error(`Mail setup failed. ${lastError.message}`);
    process.exit(1);
  }
  console.log('Mail setup is complete.');
}
