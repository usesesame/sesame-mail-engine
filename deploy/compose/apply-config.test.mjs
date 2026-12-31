import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'sesame-apply-config-'));
  const deploy = join(root, 'deploy');
  const bin = join(root, 'bin');
  mkdirSync(deploy);
  mkdirSync(bin);
  copyFileSync(join(here, 'apply-config.sh'), join(deploy, 'apply-config.sh'));
  writeFileSync(join(bin, 'docker'), `#!/bin/sh\necho "$*" >> "${join(root, 'docker.log')}"\ncase "$*" in *mail-provision*node*) exit "\${PROVISION_STATUS:-0}" ;; esac\n`);
  chmodSync(join(bin, 'docker'), 0o755);
  const secrets = (name) => {
    const folder = join(root, name);
    mkdirSync(folder);
    writeFileSync(join(folder, 'tls.crt'), 'fictional certificate');
    writeFileSync(join(folder, 'tls.key'), 'fictional key');
    return folder;
  };
  const run = (env = {}, args = []) => {
    const { SESAME_MAIL_SECRETS_DIR: _ignored, ...inherited } = process.env;
    return spawnSync('sh', [join(deploy, 'apply-config.sh'), ...args], {
      env: { ...inherited, PATH: `${bin}:${process.env.PATH}`, ...env },
      encoding: 'utf8',
    });
  };
  const dockerCalls = () => {
    try {
      return readFileSync(join(root, 'docker.log'), 'utf8');
    } catch {
      return '';
    }
  };
  return { root, deploy, secrets, run, dockerCalls, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

test('the secrets folder named in .env is the one checked', () => {
  const stage = setup();
  try {
    const folder = stage.secrets('mail-tls');
    writeFileSync(join(stage.deploy, '.env'), `SESAME_MAIL_HOSTNAME=mail.example.test\nSESAME_MAIL_SECRETS_DIR="${folder}"\n`);
    const result = stage.run();
    assert.equal(result.status, 0, result.stderr);
    assert.match(stage.dockerCalls(), /--profile setup run --rm mail-provision/);
  } finally {
    stage.cleanup();
  }
});

test('setup stops before docker when the certificate is missing', () => {
  const stage = setup();
  try {
    const empty = join(stage.root, 'empty');
    mkdirSync(empty);
    writeFileSync(join(stage.deploy, '.env'), `SESAME_MAIL_SECRETS_DIR=${empty}\n`);
    const result = stage.run();
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(`${empty}/tls.crt is missing`), result.stderr);
    assert.equal(stage.dockerCalls(), '');
  } finally {
    stage.cleanup();
  }
});

test('the shell setting wins over .env, and ./secrets is the default', () => {
  const stage = setup();
  try {
    const folder = stage.secrets('from-shell');
    writeFileSync(join(stage.deploy, '.env'), `SESAME_MAIL_SECRETS_DIR=${join(stage.root, 'missing')}\n`);
    assert.equal(stage.run({ SESAME_MAIL_SECRETS_DIR: folder }).status, 0);
    rmSync(join(stage.deploy, '.env'));
    const fallback = stage.run();
    assert.equal(fallback.status, 1);
    assert.match(fallback.stderr, /\.\/secrets\/tls\.crt is missing/);
  } finally {
    stage.cleanup();
  }
});

test('mail starts again when replacing signing keys fails, but not after a failed setup', () => {
  const stage = setup();
  try {
    const env = { SESAME_MAIL_SECRETS_DIR: stage.secrets('mail-tls'), PROVISION_STATUS: '3' };
    assert.equal(stage.run(env, ['add-signing-keys']).status, 3);
    assert.match(stage.dockerCalls(), /provision\.mjs add-signing-keys\n/);
    assert.match(stage.dockerCalls(), /up --detach --wait\n$/);
    rmSync(join(stage.root, 'docker.log'));
    assert.equal(stage.run(env).status, 3);
    assert.doesNotMatch(stage.dockerCalls(), /up --detach --wait\n/);
  } finally {
    stage.cleanup();
  }
});
