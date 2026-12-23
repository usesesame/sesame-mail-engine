import os
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
engine = Path(__file__).resolve().parents[2] / 'deploy/compose'
web = Path(os.environ['SESAME_INFRA_WEB'])
domain = 'mail.example.test'


def run(*args, **kwargs):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, **kwargs)


def image(name):
    return subprocess.check_output(['docker', 'image', 'inspect', '--format', '{{.Id}}', name], text=True).strip()


def fixture(text):
    return text.replace('mail-test.usesesame.app', domain).replace('restart: unless-stopped', 'restart: "no"')


def build(app, source, variables):
    target = root.parent / app
    target.mkdir()
    for name in ['src', 'scripts', 'design', 'public', 'index.html', 'package.json',
                 'package-lock.json', 'tsconfig.json', 'vite.config.ts', 'svelte.config.js']:
        item = source / name
        if item.is_dir():
            shutil.copytree(item, target / name)
        elif item.is_file():
            shutil.copyfile(item, target / name)
    (target / 'node_modules').symlink_to(source / 'node_modules')
    run('npm', 'run', 'build', cwd=target, env={'PATH': os.environ['PATH'], 'HOME': os.environ['HOME'], **variables})
    dist = target / 'dist'
    (www / (app + '.headers')).write_bytes(headers(app, (dist / '_headers').read_text()))
    (www / app).mkdir()
    for name in ['assets', 'favicon.svg', 'index.html']:
        (dist / name).rename(www / app / name)


sys.path.insert(0, str(web))
from build_web import headers, SETTINGS

os.umask(0o022)
root.mkdir(mode=0o700)
www = root / 'www'
www.mkdir()
(root / 'web').mkdir()
for name in ['config.json', 'compose.yaml', 'provision.mjs']:
    shutil.copyfile(engine / name, root / name)
shutil.copyfile(Path(os.environ['SESAME_ACCESS_DIR']) / 'prepare.py', root / 'prepare.py')
run(sys.executable, '-B', 'prepare.py', 'initialize', image(os.environ['SESAME_MAIL_ENGINE_IMAGE']),
    image(os.environ['SESAME_ACCOUNT_IMAGE']), str(root / 'sockets'), cwd=root)
(root / 'prepare.py').unlink()
env = root / '.env'
env.write_text(fixture(env.read_text()))
(root / 'compose.yaml').write_text(fixture((root / 'compose.yaml').read_text()))
public = fixture((web / 'public.yaml').read_text()).split('    external: true')[0]
public = public.replace('    build: !reset null', '''    build: !reset null
    volumes:
      - ./ca.crt:/etc/ssl/certs/ca-certificates.crt:ro''')
public += '''    internal: true
    driver_opts:
      com.docker.network.bridge.gateway_mode_ipv4: isolated
    ipam:
      config:
        - subnet: 172.30.211.0/29
'''
(root / 'public.yaml').write_text(public)
edge = fixture((web / 'edge.yaml').read_text()).split('\nnetworks:')[0]
edge = edge.replace('    ports:\n      - "${WEB_IP:?}:443:443/tcp"', '').replace('gw_priority: 1','ipv4_address: 172.30.212.2')
edge = edge.replace('      - ./certificates:/data', '').replace('[/tmp, /config]', '[/tmp, /config, /data]')
(root / 'edge.yaml').write_text(edge + '''
networks:
  public:
    internal: true
    ipam:
      config:
        - subnet: 172.30.212.0/29
''')
(www / 'active').write_text(fixture((web / 'live').read_text()))
options = (web / 'options').read_text()
start = options.index('    tls {')
end = options.index('    header {', start)
(www / 'options').write_text(options[:start] + '    tls /srv/edge.crt /srv/edge.key\n' + options[end:])
key = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes']
run('openssl', 'req', '-x509', *key, '-days', '1', '-subj', '/CN=Lab CA', '-addext','basicConstraints=critical,CA:TRUE',
    '-keyout', '../ca.key', '-out', 'ca.crt', cwd=root)
run('openssl', 'req', '-new', *key, '-subj', '/CN=' + domain, '-addext',
    f'subjectAltName=DNS:{domain},DNS:*.{domain}', '-keyout', 'www/edge.key', '-out', '../edge.csr', cwd=root)
run('openssl', 'x509', '-req', '-in', '../edge.csr', '-CA', 'ca.crt', '-CAkey', '../ca.key',
    '-copy_extensions', 'copy', '-days', '1', '-out', 'www/edge.crt', cwd=root)
(root.parent / 'ca.key').unlink()
for name in ['tls.key', 'tls.crt']:
    (root / 'secrets' / name).unlink()
run('openssl', 'req', '-x509', *key, '-days','1','-subj','/CN=mx1.' + domain, '-addext',
    f'subjectAltName=DNS:mx1.{domain},IP:127.0.0.1', '-keyout','secrets/tls.key','-out','secrets/tls.crt',cwd=root)
shutil.copyfile(root / 'secrets/tls.crt', www / 'tls.crt')
for app, source in [('mail', Path(os.environ['SESAME_MAIL_DIR'])), ('account', Path(os.environ['SESAME_SERVER_DIR']) / 'web/account')]:
    values = {k: fixture(v).replace('https://usesesame.app', 'https://' + domain) for k,v in SETTINGS[app].items()}
    build(app, source, values)
