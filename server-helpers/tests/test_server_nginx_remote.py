import base64
import datetime
import hashlib
import json
import subprocess
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

if os.name != 'posix':
    if __name__ == '__main__':
        sys.exit(0)
    raise unittest.SkipTest('The remote server helper targets Linux.')

SRC = Path(__file__).resolve().parents[1] / 'src'
packed = base64.b64encode(zlib.compress((SRC / 'server_system_remote.py').read_bytes(), 9)).decode()
topic = base64.b64encode(zlib.compress((SRC / 'server_nginx_remote.py').read_bytes(), 9)).decode()
SOURCE = ("import base64,zlib\n_nito_entry=__name__\n__name__='nito_system'\n"
          "exec(compile(zlib.decompress(base64.b64decode(b'" + packed + "')),'<nito-system>','exec'))\n"
          "__name__=_nito_entry\nexec(compile(zlib.decompress(base64.b64decode(b'" + topic + "')),'<nito-nginx>','exec'))\n")
module = {'__name__': 'nito_nginx_test', '__nito_source__': SOURCE}
exec(compile(SOURCE, '<test>', 'exec'), module)
Nginx, Error = module['Nginx'], module['Error']

DEBIAN_CONF = """user www-data;
worker_processes auto;
events { worker_connections 768; }
http {
    include /etc/nginx/mime.types;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
"""
FEDORA_CONF = """user nginx;
events {}
http {
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 80 default_server;
        server_name _;
        root /usr/share/nginx/html;
    }
}
"""
HAND_SITE = """# a site made by hand
server {
    listen 80;
    listen [::]:80;
    server_name shop.example www.shop.example; # names
    root "/srv/shop";
    location ~ \\.php$ { fastcgi_pass unix:/run/php/php8.4-fpm.sock; }
}
server {
    listen 443 ssl;
    server_name shop.example;
    ssl_certificate /etc/letsencrypt/live/shop.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example/privkey.pem;
    root /srv/shop;
}
"""

class NginxTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.calls = []
        self.answers = {}
        self.programs = {'nginx', 'systemctl', 'openssl', 'apt-get', 'apt-cache', 'certbot'}
        self.active = True
        self.helper = Nginx({'port': 22}, str(self.root), owner=os.getuid(), trusted=lambda path: path)
        self.helper.tool = lambda name: '/usr/sbin/' + name if name in self.programs else None
        self.helper.manager = lambda: ('apt', '/usr/bin/apt-get')
        self.helper.release = lambda: {'ID': 'debian'}
        self.helper.text = self.query
        self.helper.web_user = lambda: 'www-data'
        self.helper.waits = lambda name, tool: True
        self.owned = []
        original = os.chown
        os.chown = lambda path, uid, gid: self.owned.append(path)
        self.addCleanup(setattr, os, 'chown', original)
        import pwd
        import types
        account = types.SimpleNamespace(pw_uid=1234, pw_gid=1234)
        pwnam = pwd.getpwnam
        pwd.getpwnam = lambda name: account
        self.addCleanup(setattr, pwd, 'getpwnam', pwnam)
        (self.root / 'run/systemd/system').mkdir(parents=True)
        self.write('etc/nginx/nginx.conf', DEBIAN_CONF)
        (self.root / 'etc/nginx/sites-available').mkdir(parents=True)
        (self.root / 'etc/nginx/sites-enabled').mkdir(parents=True)
        (self.root / 'etc/nginx/conf.d').mkdir(parents=True)
        (self.root / 'usr/sbin').mkdir(parents=True)
        (self.root / 'usr/sbin/php-fpm8.4').touch()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def query(self, args, timeout=20):
        self.calls.append(args)
        name = os.path.basename(args[0])
        if name == 'apt-cache':
            return 0, self.answers.get('policy', 'postgresql-17:\n  Candidate: 17.12-0+deb13u1\n'), ''
        if name == 'nginx' and '-v' in args:
            return 0, '', 'nginx version: nginx/1.26.3\n'
        if name == 'nginx' and '-t' in args:
            return self.answers.get('test', (0, '', 'syntax is ok'))
        if name == 'systemctl' and ('is-active' in args or 'is-enabled' in args):
            return (0 if self.active and 'timer' not in args[-1] else 3), '', ''
        if name == 'openssl':
            return 0, 'notAfter=Mar  5 10:11:12 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:shop.example, DNS:www.shop.example\n', ''
        return 0, '', ''

    def test_reader_handles_quotes_comments_and_blocks(self):
        tree = module['nginx_tree'](HAND_SITE)
        servers = module['nginx_find'](tree, 'server')
        self.assertEqual(len(servers), 2)
        names = [item['args'] for item in servers[0]['children'] if item['name'] == 'server_name']
        self.assertEqual(names, [['shop.example', 'www.shop.example']])
        roots = [item['args'] for item in servers[0]['children'] if item['name'] == 'root']
        self.assertEqual(roots, [['/srv/shop']])
        self.assertEqual(module['nginx_find'](servers[0]['children'], 'fastcgi_pass')[0]['args'], ['unix:/run/php/php8.4-fpm.sock'])

    def test_layout_and_inventory_on_debian(self):
        self.assertEqual(self.helper.layout(), {'kind': 'sites', 'available': '/etc/nginx/sites-available', 'enabled': '/etc/nginx/sites-enabled', 'suffix': '',
                                                'others': ['/etc/nginx/conf.d/*.conf']})
        site = self.write('etc/nginx/sites-available/shop', HAND_SITE)
        os.symlink(str(site), str(self.root / 'etc/nginx/sites-enabled/shop'))
        self.write('etc/nginx/sites-available/old.conf', 'server { listen 8080; server_name old.example; root /srv/old; }')
        self.write('etc/nginx/conf.d/api.conf', 'server { listen 80; server_name api.example; location / { proxy_pass http://127.0.0.1:3000; } }')
        self.write('etc/letsencrypt/live/shop.example/cert.pem', 'x')
        state = self.helper.nginx_state()
        self.assertTrue(state['ok'] and state['nginx'] and state['php'] and state['certbot'] and not state['postgresql'])
        self.assertEqual(state['version'], '1.26.3')
        self.assertEqual(state['layout'], 'sites')
        self.assertEqual(state['installable'], ['postgresql-17'])
        self.assertEqual(state['problem'], '')
        self.answers['test'] = (1, '', 'nginx: [emerg] unknown directive')
        self.assertEqual(self.helper.nginx_state()['problem'], 'nginx: [emerg] unknown directive')
        self.answers.pop('test')
        self.assertEqual(len(state['snapshot']), 64)
        by_id = {site['id']: site for site in state['sites']}
        self.assertEqual(sorted(by_id), ['api', 'old', 'shop'])
        shop = by_id['shop']
        self.assertEqual((shop['name'], shop['names'], shop['kind'], shop['root'], shop['enabled'], shop['tls'], shop['managed']),
                         ('shop.example', ['shop.example', 'www.shop.example'], 'php', '/srv/shop', True, True, False))
        self.assertEqual((shop['certificate'], shop['expires'], shop['ports']), ('shop.example', '2027-03-05', ['80', '443']))
        self.assertEqual(shop['expiresAt'], int(datetime.datetime(2027, 3, 5, 10, 11, 12, tzinfo=datetime.timezone.utc).timestamp()))
        self.assertEqual((by_id['old']['enabled'], by_id['old']['ports'], by_id['old']['kind']), (False, ['8080'], 'static'))
        self.assertEqual((by_id['api']['kind'], by_id['api']['upstream'], by_id['api']['enabled']), ('proxy', 'http://127.0.0.1:3000', True))
        self.assertEqual([item['name'] for item in state['certificates']], ['shop.example'])

    def test_fedora_layout_lists_the_default_server_read_only(self):
        self.write('etc/nginx/nginx.conf', FEDORA_CONF)
        self.helper = Nginx({'port': 22}, str(self.root), owner=os.getuid(), trusted=lambda path: path)
        self.helper.tool = lambda name: '/usr/sbin/' + name if name in self.programs else None
        self.helper.text = self.query
        self.helper.web_user = lambda: 'nginx'
        self.assertEqual(self.helper.layout(), {'kind': 'confd', 'folder': '/etc/nginx/conf.d', 'suffix': '.conf', 'others': []})
        self.write('etc/nginx/conf.d/blog.conf.off', 'server { server_name blog.example; root /srv/blog; }')
        state = self.helper.nginx_state()
        self.assertEqual([(site['id'], site['enabled'], bool(site.get('system'))) for site in state['sites']], [('nginx.conf', True, True), ('blog', False, False)])
        with self.assertRaises(Error):
            self.helper.site_of({'file': '/etc/nginx/nginx.conf'}, state)

    def apply(self, action, state=None):
        state = state or self.helper.nginx_state()
        return self.helper.handle_nginx({'op': 'apply', 'snapshot': state['snapshot'], 'action': action})

    def php_pool(self):
        import socket
        sock = self.root / 'run/php/php8.4-fpm.sock'
        sock.parent.mkdir(parents=True)
        try:
            listener = socket.socket(socket.AF_UNIX)
            self.addCleanup(listener.close)
            listener.bind(str(sock))
        except PermissionError:
            self.write('etc/php/8.4/fpm/pool.d/www.conf', 'listen = /run/php/php8.4-fpm.sock\n')

    def test_smtp_account_identity(self):
        name = 'example.com'
        old = dict(mode='smtp', sender='web@example.com', user='web', host='smtp.example.com', port=587, security='starttls')
        self.write('etc/nito-msmtp/example.com.secret', 'test')
        changed = dict(old, host='other.example.com')
        with self.assertRaises(Error):
            self.helper.mail_action({'mail': changed}, name, old, True)
        self.assertEqual(self.helper.mail_action({'mail': dict(changed, password='new')}, name, old, True), (changed, 'new'))
        self.assertEqual(self.helper.mail_action({'mail': old}, name, old, True), (old, None))
        self.assertFalse(self.helper.smtp_host('fe80::1%invalid scope'))

    def test_failed_service_reload(self):
        self.helper.nginx_test = lambda: (0, '', '')
        self.helper.changed = lambda *args: module['fail']('failed', 'refused')
        restored = []
        with self.assertRaises(Error):
            self.helper.reload(lambda: restored.append(True))
        self.assertEqual(restored, [True])

    def test_create_website_with_php_and_folders(self):
        self.write('etc/nginx/sites-available/default', 'server { listen 80 default_server; server_name _; root /var/www/html; }')
        self.php_pool()
        state = self.apply({'kind': 'create', 'name': 'example.com', 'aliases': ['www.example.com'], 'php': True})
        site = next(item for item in state['sites'] if item['id'] == 'example.com')
        self.assertEqual((site['kind'], site['enabled'], site['managed'], site['root'], site['tls']), ('php', True, True, '/var/www/example.com/html', False))
        self.assertEqual(site['names'], ['example.com', 'www.example.com'])
        self.assertEqual(site['settings']['php'], '/run/php/php8.4-fpm.sock')
        text = (self.root / 'etc/nginx/sites-available/example.com.conf').read_text()
        self.assertTrue(text.startswith('# nito-site {'))
        self.assertIn('fastcgi_pass unix:/run/php/php8.4-fpm.sock;', text)
        self.assertIn('location ^~ /.well-known/acme-challenge/', text)
        self.assertNotIn('ssl_certificate', text)
        self.assertTrue(os.path.islink(self.root / 'etc/nginx/sites-enabled/example.com.conf'))
        page = (self.root / 'var/www/example.com/html/index.html').read_text()
        self.assertIn('<p>This website is ready.</p>', page)
        self.assertNotIn('example.com', page)
        self.assertNotIn('/var/www', page)
        self.assertIn(['/usr/sbin/nginx', '-t'], self.calls)
        self.assertIn(['/usr/sbin/systemctl', 'is-active', '--quiet', 'nginx.service'], self.calls)
        for action in ({'kind': 'create', 'name': 'example.com'}, {'kind': 'create', 'name': 'Example.com'}, {'kind': 'create', 'name': 'a b.com'},
                       {'kind': 'create', 'name': 'ok.example', 'root': '/etc'}, {'kind': 'proxy', 'name': 'ok.example', 'upstream': 'ftp://x'}):
            with self.assertRaises(Error):
                self.apply(action)
        state = self.apply({'kind': 'disable', 'file': site['file']})
        self.assertFalse(next(item for item in state['sites'] if item['id'] == 'example.com')['enabled'])
        self.assertFalse(os.path.lexists(self.root / 'etc/nginx/sites-enabled/example.com.conf'))
        state = self.apply({'kind': 'enable', 'file': site['file']})
        self.assertTrue(next(item for item in state['sites'] if item['id'] == 'example.com')['enabled'])
        self.answers['test'] = (1, '', 'nginx: [emerg] unknown directive')
        with self.assertRaises(Error) as refused:
            self.apply({'kind': 'disable', 'file': site['file']})
        self.assertEqual(refused.exception.code, 'refused')
        self.assertTrue(os.path.lexists(self.root / 'etc/nginx/sites-enabled/example.com.conf'))
        self.answers.pop('test')
        state = self.apply({'kind': 'remove', 'file': site['file'], 'deleteFolder': True})
        self.assertNotIn('example.com', [item['id'] for item in state['sites']])
        self.assertFalse((self.root / 'var/www/example.com').exists())
        self.assertFalse((self.root / 'etc/nginx/sites-available/example.com.conf').exists())

    def test_website_mail_modes_msmtp_and_test_mail(self):
        self.php_pool()
        jobs = []
        self.helper.package_job = lambda manager, kind, arguments, holder=None: jobs.append(arguments)
        self.helper.holder = lambda manager: None
        self.helper.manager_busy = lambda manager: False
        original = os.fchown
        os.fchown = lambda descriptor, uid, gid: self.owned.append(('file', uid, gid))
        self.addCleanup(setattr, os, 'fchown', original)
        conf = self.root / 'etc/nginx/sites-available/example.com.conf'
        old = self.root / 'etc/nginx/sites-available/old.example.conf'
        self.apply({'kind': 'create', 'name': 'old.example', 'php': True})
        text = old.read_text().replace('        fastcgi_param PHP_ADMIN_VALUE "sendmail_path=/usr/sbin/sendmail -t -i";\n', '')
        head, _, rest = text.partition('\n')
        settings = json.loads(head[len('# nito-site '):]); settings['sha'] = hashlib.sha256(rest.encode()).hexdigest()
        old.write_text('# nito-site ' + json.dumps(settings, separators=(',', ':'), sort_keys=True) + '\n' + rest)
        self.assertNotIn('sendmail_path', old.read_text())
        state = self.apply({'kind': 'create', 'name': 'example.com', 'php': True})
        self.assertIn('fastcgi_param PHP_ADMIN_VALUE "sendmail_path=/usr/sbin/sendmail -t -i";', conf.read_text())
        self.assertIn('fastcgi_param PHP_ADMIN_VALUE "sendmail_path=/usr/sbin/sendmail -t -i";', old.read_text())
        self.assertFalse(next(item for item in state['sites'] if item['id'] == 'old.example').get('edited'))
        self.assertFalse(state['postfix'] or state['msmtp'])
        site = next(item for item in state['sites'] if item['id'] == 'example.com')
        state = self.apply({'kind': 'edit', 'file': site['file'], 'root': site['root'], 'php': True, 'certificate': 'none', 'mail': {'mode': 'off'}})
        site = next(item for item in state['sites'] if item['id'] == 'example.com')
        self.assertEqual(site['settings']['mail'], {'mode': 'off'})
        self.assertIn('        fastcgi_param PHP_ADMIN_VALUE "sendmail_path=/bin/false";\n        fastcgi_pass', conf.read_text())
        edit = {'kind': 'edit', 'file': site['file'], 'root': site['root'], 'php': True, 'certificate': 'none'}
        with self.assertRaises(Error) as missing:
            self.apply(dict(edit, mail={'mode': 'postfix', 'sender': 'noreply@example.com'}))
        self.assertEqual(missing.exception.code, 'blocked')
        self.write('usr/sbin/postfix', ''); self.write('usr/sbin/sendmail', '')
        state = self.apply(dict(edit, mail={'mode': 'postfix', 'sender': 'noreply@example.com'}))
        self.assertTrue(state['postfix'])
        self.assertIn('fastcgi_param PHP_ADMIN_VALUE "sendmail_path=/usr/sbin/sendmail -t -i -f noreply@example.com";', conf.read_text())
        for bad in ({'mode': 'postfix', 'sender': 'no reply@example.com'}, {'mode': 'postfix', 'sender': 'x"@example.com'}, {'mode': 'other'},
                    {'mode': 'smtp', 'sender': 'a@example.com', 'host': 'smtp example', 'port': 587, 'security': 'starttls', 'user': ''},
                    {'mode': 'smtp', 'sender': 'a@example.com', 'host': 'smtp.example', 'port': 0, 'security': 'starttls', 'user': ''},
                    {'mode': 'smtp', 'sender': 'a@example.com', 'host': 'smtp.example', 'port': 587, 'security': 'none', 'user': ''},
                    {'mode': 'smtp', 'sender': 'a@example.com', 'host': 'smtp.example', 'port': 587, 'security': 'tls', 'user': 'a b'},
                    {'mode': 'smtp', 'sender': 'a@example.com', 'host': 'smtp.example', 'port': 587, 'security': 'tls', 'user': 'u'},
                    {'mode': 'smtp', 'sender': 'a@example.com', 'host': 'smtp.example', 'port': 587, 'security': 'tls', 'user': 'u', 'password': 'a\nb'}):
            with self.assertRaises(Error):
                self.apply(dict(edit, mail=bad))
        smtp = {'mode': 'smtp', 'sender': 'noreply@example.com', 'host': 'smtp.provider.example', 'port': 587, 'security': 'starttls',
                'user': 'web@provider.example', 'password': 'p"w\\x y'}
        state = self.apply(dict(edit, mail=smtp))
        site = next(item for item in state['sites'] if item['id'] == 'example.com')
        self.assertEqual(site['settings']['mail'], {key: value for key, value in smtp.items() if key != 'password'})
        text = conf.read_text()
        self.assertNotIn('p"w', text)
        self.assertIn('sendmail_path=/usr/bin/msmtp -C /etc/nito-msmtp/example.com.conf -t";', text)
        account, secret = self.root / 'etc/nito-msmtp/example.com.conf', self.root / 'etc/nito-msmtp/example.com.secret'
        lines = account.read_text().splitlines()
        for line in ('host smtp.provider.example', 'port 587', 'tls on', 'tls_starttls on', 'auth on', 'user web@provider.example',
                     'passwordeval /bin/cat /etc/nito-msmtp/example.com.secret', 'from noreply@example.com', 'add_missing_from_header on'):
            self.assertIn(line, lines)
        self.assertNotIn('p"w', account.read_text())
        self.assertEqual(secret.read_bytes(), 'p"w\\x y'.encode())
        self.assertEqual((oct(os.stat(account).st_mode & 0o777), oct(os.stat(secret).st_mode & 0o777)), ('0o640', '0o600'))
        self.assertIn(('file', 1234, 1234), self.owned)
        self.assertIn(('file', os.getuid(), 1234), self.owned)
        self.assertIn('package_job_msmtp', ' '.join(jobs[-1]))
        self.assertIn('"install", "msmtp"', jobs[-1][-1])
        self.write('usr/bin/msmtp', '')
        jobs.clear()
        self.apply(dict(edit, mail=dict(smtp, password='', port=465, security='tls')))
        self.assertIn('tls_starttls off', account.read_text().splitlines())
        self.assertEqual(secret.read_bytes(), 'p"w\\x y'.encode())
        self.assertEqual(jobs, [])
        with self.assertRaises(Error):
            self.apply(dict(edit, mail=dict(smtp, user='other@provider.example', password='')))
        self.apply(dict(edit, mail=dict(smtp, user='', password='')))
        self.assertIn('auth off', account.read_text().splitlines())
        self.assertFalse(secret.exists())
        sent = []
        self.helper.run = lambda args, data=None, timeout=20: sent.append((args, data)) or (0, b'', b'')
        self.programs.add('runuser')
        site = next(item for item in self.helper.nginx_state()['sites'] if item['id'] == 'example.com')
        self.apply({'kind': 'testmail', 'file': site['file'], 'to': 'me@example.org'})
        args, data = sent[-1]
        self.assertEqual(args[:4], ['/usr/sbin/runuser', '-u', 'www-data', '--'])
        self.assertEqual(args[4:], [str(self.root / 'usr/bin/msmtp'), '-C', '/etc/nito-msmtp/example.com.conf', '-t'])
        self.assertIn(b'To: <me@example.org>', data); self.assertIn(b'From: <noreply@example.com>', data)
        with self.assertRaises(Error):
            self.apply({'kind': 'testmail', 'file': site['file'], 'to': 'not an address'})
        self.helper.run = lambda args, data=None, timeout=20: (1, b'', b'msmtp: authentication failed')
        with self.assertRaises(Error) as refused:
            self.apply({'kind': 'testmail', 'file': site['file'], 'to': 'me@example.org'})
        self.assertEqual((refused.exception.code, refused.exception.detail), ('refused', 'msmtp: authentication failed'))
        self.apply(dict(edit, mail=smtp))
        self.answers['test'] = (1, '', 'nginx: [emerg] x')
        with self.assertRaises(Error):
            self.apply(dict(edit, mail={'mode': 'postfix', 'sender': 'noreply@example.com'}))
        self.answers.pop('test')
        self.assertTrue(account.exists() and secret.exists())
        self.apply(dict(edit, php=False))
        self.assertFalse(account.exists() or secret.exists())
        self.assertNotIn('sendmail_path', conf.read_text())
        self.assertNotIn('.php', conf.read_text())
        state = self.apply(dict(edit, mail=smtp))
        self.assertTrue(account.exists())
        site = next(item for item in state['sites'] if item['id'] == 'example.com')
        self.apply({'kind': 'remove', 'file': site['file']})
        self.assertFalse(account.exists() or secret.exists() or (self.root / 'etc/nito-msmtp').exists())
        self.assertIsNone(module['Nginx'].stored_mail({'mode': 'smtp', 'sender': 'a@example.com'}))
        self.assertEqual(module['Nginx'].stored_mail({'mode': 'smtp', 'sender': 'a@example.com', 'host': '192.0.2.7', 'port': 25,
                                                      'security': 'starttls', 'user': ''})['host'], '192.0.2.7')

    def test_proxy_cannot_point_to_its_own_listener(self):
        target = dict(kind='proxy', name='app.example', aliases=['www.app.example'])
        for url in ('http://127.0.0.1:80', 'http://localhost', 'http://LOCALHOST/app', 'http://127.1',
                    'http://127.0.0.2:080', 'http://[::1]:80', 'http://[::ffff:127.0.0.1]', 'http://[::]',
                    'http://0.0.0.0:80', 'http://app.example', 'http://WWW.app.example:80/foo'):
            with self.subTest(url=url), self.assertRaises(Error) as refused:
                self.apply(dict(target, upstream=url))
            self.assertEqual(refused.exception.code, 'blocked')
        for url in ('https://localhost', 'https://[::1]:443', 'http://127.0.0.1:443'):
            with self.subTest(url=url), self.assertRaises(Error) as refused:
                self.apply(dict(target, upstream=url, certificate='upload'))
            self.assertEqual(refused.exception.code, 'blocked')
        self.assertFalse((self.root / 'etc/nginx/sites-available/app.example.conf').exists())
        self.assertFalse((self.root / 'var/www/app.example').exists())
        self.apply(dict(kind='create', name='shop.example'))
        state = self.apply(dict(target, upstream='http://127.0.0.1:8080'))
        site = next(item for item in state['sites'] if item['id'] == 'app.example')
        self.assertEqual(site['ports'], ['80'])
        path = self.root / site['file'].lstrip('/')
        original = path.read_bytes()
        with self.assertRaises(Error) as invalid:
            self.apply(dict(kind='edit', file=site['file'], upstream='http://127.0.0.1:80', certificate='none'))
        self.assertEqual(invalid.exception.code, 'blocked')
        with self.assertRaises(Error) as text:
            self.apply(dict(kind='text', file=site['file'], digest=site['digest'], text=original.decode().replace(':8080', ':80')))
        self.assertEqual(text.exception.code, 'blocked')
        self.assertEqual(path.read_bytes(), original)
        self.apply(dict(kind='disable', file=site['file']))
        path.write_bytes(original.replace(b':8080', b':80'))
        with self.assertRaises(Error) as online:
            self.apply(dict(kind='enable', file=site['file']))
        self.assertEqual(online.exception.code, 'blocked')
        self.assertFalse((self.root / 'etc/nginx/sites-enabled/app.example.conf').exists())

    def test_proxy_external_port_and_server_addresses(self):
        self.programs.update(('getent', 'ip'))
        def network(args, timeout=20):
            if args[0].endswith('/ip'):
                return 0, '1: dev inet 192.0.2.18/24\n2: dev inet6 2001:db8::8/64\n', ''
            if args[0].endswith('/getent'):
                return 0, '192.0.2.18 STREAM internal.example' if args[-1] == 'internal.example' else '192.0.2.9 STREAM app', ''
            return self.query(args, timeout)
        self.helper.text = network
        for host in ('192.0.2.18', '[2001:db8::8]', 'internal.example'):
            with self.assertRaises(Error) as invalid:
                self.apply(dict(kind='proxy', name='proxy.example', upstream='http://' + host))
            self.assertEqual(invalid.exception.code, 'blocked')
        self.apply(dict(kind='proxy', name='a.example', upstream='http://192.0.2.9:80'))
        self.apply(dict(kind='proxy', name='b.example', upstream='https://external.example:443'))
        state = self.apply(dict(kind='proxy', name='c.example', upstream='https://127.0.0.1:443'))
        site = next(item for item in state['sites'] if item['id'] == 'c.example')
        with self.assertRaises(Error) as invalid:
            self.apply(dict(kind='certificate', file=site['file']))
        self.assertIn('proxy points back', str(invalid.exception))

    def test_proxy_site_and_https_text(self):
        state = self.apply({'kind': 'proxy', 'name': 'app.example', 'upstream': 'http://127.0.0.1:3000/', 'websocket': True})
        site = next(item for item in state['sites'] if item['id'] == 'app.example')
        self.assertEqual((site['kind'], site['upstream']), ('proxy', 'http://127.0.0.1:3000'))
        text = (self.root / 'etc/nginx/sites-available/app.example.conf').read_text()
        self.assertIn('proxy_set_header Upgrade $http_upgrade;', text)
        self.assertNotIn('index index.html', text)
        settings = dict(site['settings'], tls=True, certificate='app.example')
        secure = self.helper.render(settings)
        self.assertIn('listen 443 ssl;\n    http2 on;', secure)
        self.assertNotIn('[::]', secure)
        self.write('proc/net/if_inet6', '00000000000000000000000000000001 01 80 10 80       lo\n')
        self.assertIn('listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;', self.helper.render(settings))
        self.assertIn('return 301 https://$host$request_uri;', secure)
        self.assertIn('ssl_certificate /etc/letsencrypt/live/app.example/fullchain.pem;', secure)
        self.assertEqual(secure.count('location ^~ /.well-known/acme-challenge/'), 2)
        started = []
        self.helper.begin_task = lambda name, manager, command: started.append((name, command))
        self.apply({'kind': 'certificate', 'file': site['file'], 'email': 'admin@example.com'})
        self.assertEqual(started[0][0], 'certificate ' + site['file'])
        self.assertIn('certificate_job', started[0][1][3])
        task = json.loads(started[0][1][4])
        self.assertEqual(task['command'][:5], ['/usr/sbin/certbot', 'certonly', '--webroot', '-w', '/var/www/app.example/html'])
        self.assertIn('-m', task['command'])
        self.assertIn('--deploy-hook', task['command'])
        with self.assertRaises(Error):
            self.apply({'kind': 'certificate', 'file': site['file'], 'email': 'not an address'})
        self.apply({'kind': 'disable', 'file': site['file']})
        with self.assertRaises(Error) as offline:
            self.apply({'kind': 'certificate', 'file': site['file']})
        self.assertEqual(offline.exception.code, 'blocked')

    def test_https_policy_is_identical_for_certbot_and_uploaded_certificates(self):
        options = self.write('etc/letsencrypt/options-ssl-nginx.conf', 'ssl_protocols TLSv1;\n')
        self.write('etc/letsencrypt/ssl-dhparams.pem', 'old')
        site = self.apply(dict(kind='create', name='secure.example'))['sites'][0]
        for certificate, own in [('secure.example', ''), ('', '/etc/ssl/nito/secure.example/certificate.pem')]:
            settings = dict(site['settings'], tls=True, certificate=certificate, ownCertificate=own, ownKey='/etc/ssl/nito/secure.example/key.pem')
            secure = self.helper.render(settings)
            self.assertEqual(secure.count('ssl_protocols '), 1)
            self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', secure)
            self.assertNotIn('options-ssl-nginx.conf', secure)
            self.assertNotIn('ssl_dhparam', secure)
            self.assertIn('ssl_session_tickets off;', secure)
            self.assertIn('ssl_early_data off;', secure)
            self.assertIn('add_header Strict-Transport-Security "max-age=31536000" always;', secure)
            self.assertIn('return 301 https://$host$request_uri;', secure)
            self.assertIn('location ^~ /.well-known/acme-challenge/', secure)
            ciphers = secure.split('ssl_ciphers ')[1].split(';')[0].split(':')
            self.assertEqual(set(ciphers), {'ECDHE-' + key + '-' + cipher for key in ('RSA', 'ECDSA')
                                           for cipher in ('AES128-GCM-SHA256', 'AES256-GCM-SHA384', 'CHACHA20-POLY1305')})
        self.assertEqual(options.read_text(), 'ssl_protocols TLSv1;\n')
        with patch.object(self.helper, 'nginx_version', return_value='1.14.2'):
            self.assertNotIn('ssl_early_data', self.helper.render(settings))

    def test_certificate_key_choice_for_new_supported_certbot_only(self):
        site = self.apply(dict(kind='create', name='fresh.example'))['sites'][0]
        self.helper.text = lambda args, timeout=20: (0, '--key-type --elliptic-curve', '') if '--help' in args else self.query(args, timeout)
        with patch.object(self.helper, 'begin_task') as start:
            def command():
                self.apply(dict(kind='certificate', file=site['file']))
                return json.loads(start.call_args[0][2][-1])['command']
            args = command()
            self.assertEqual(args[args.index('--key-type') + 1], 'ecdsa')
            self.assertEqual(args[args.index('--elliptic-curve') + 1], 'secp384r1')
            renewal = self.write('etc/letsencrypt/renewal/fresh.example.conf', 'key_type = rsa')
            self.assertNotIn('--key-type', command())
            renewal.unlink()
            self.write('etc/letsencrypt/live/fresh.example/cert.pem', 'certificate')
            self.assertNotIn('--key-type', command())
            (self.root / 'etc/letsencrypt/live/fresh.example/cert.pem').unlink()
            self.helper.text = self.query
            self.assertNotIn('--key-type', command())

    def test_install_plan_and_snapshot_guard(self):
        self.programs = {'systemctl', 'apt-get'}
        state = self.helper.nginx_state()
        self.assertFalse(state['nginx'])
        self.assertEqual(state['installable'][:2], ['nginx', 'certbot'])
        self.assertIn('python3-certbot-nginx', state['installable'])
        self.assertEqual(state['manager'], 'apt')
        self.assertEqual(state['sites'], [])
        with self.assertRaises(Error) as changed:
            self.helper.handle_nginx({'op': 'apply', 'snapshot': 'x' * 64, 'action': {'kind': 'install'}})
        self.assertEqual(changed.exception.code, 'changed')
        self.helper.manager = lambda: ('pacman', '/usr/bin/pacman')
        plan = self.helper.install_plan({'nginx': False, 'php': True, 'certbot': True, 'postgresql': True})
        self.assertEqual(plan['command'], ['/usr/bin/pacman', '-S', '--noconfirm', '--needed', 'nginx'])
        self.helper.manager = lambda: ('xbps', '/usr/bin/xbps-install')
        self.assertIsNone(self.helper.install_plan({'nginx': False, 'php': False, 'certbot': False, 'postgresql': False}))

    def test_apt_web_components(self):
        full = 'nginx:\n  Candidate: 1.28\nphp-fpm:\n  Candidate: 2:8.5+99\ncertbot:\n  Candidate: 4.0\npython3-certbot-nginx:\n  Candidate: 4.0\n'
        self.answers['policy'] = full + 'postgresql-15:\n  Candidate: 15.18-1\npostgresql-19:\n  Candidate: 19.0~rc1-1\n'
        plan = self.helper.install_plan({})
        self.assertIn('php-fpm', plan['packages'])
        self.assertNotIn('php-opcache', plan['packages'])
        self.assertIn('python3-certbot-nginx', plan['packages'])
        self.assertNotIn('postgresql', plan['components'])
        self.assertIn('--no-remove', plan['command'])
        before = self.helper.nginx_state()
        self.assertEqual(before['unavailable'], ['postgresql'])
        self.assertEqual(before['installable'], [])
        self.answers['policy'] += 'postgresql-17:arm64:\n  Candidate: 17.12-1\npostgresql-18:\n  Candidate: 18.3-1\n'
        self.assertEqual(self.helper.nginx_state()['installable'], ['postgresql-18'])
        with self.assertRaises(Error) as changed:
            self.helper.handle_nginx({'op':'apply', 'snapshot':before['snapshot'], 'action':{'kind':'install'}})
        self.assertEqual(changed.exception.code, 'changed')
        self.write('var/lib/postgresql/15/main/PG_VERSION', '15')
        self.assertNotIn('postgresql', self.helper.install_plan({})['components'])

    def test_apt_missing_packages(self):
        self.answers['policy'] = 'nginx:\n  Candidate: 1.28\ncertbot:\n  Candidate: (none)\npostgresql-18:\n  Candidate: 18.3-1\n'
        self.assertEqual(self.helper.install_plan({})['packages'], ['nginx', 'postgresql-18'])
        self.programs.remove('apt-cache')
        self.assertIsNone(self.helper.install_plan({'nginx': True, 'php': True, 'certbot': True}))
        self.programs.add('apt-cache')
        self.answers['policy'] = 'postgresql-19:\n  Candidate: 19.1;invalid\npostgresql-18:\n  Candidate: 16.3\n'
        self.assertNotIn('postgresql', self.helper.install_plan({})['components'])

    def test_certbot_and_rpm_sources(self):
        for manager in ('dnf', 'yum'):
            self.helper.manager = lambda: (manager, '/usr/bin/' + manager)
            listing = 'nginx.x86_64 1.26 AppStream\npostgresql-server.x86_64 18beta1-4.fc43 fedora\npostgresql17-server.x86_64 17.6-1.fc43 fedora\n'
            self.helper.text = lambda args, timeout: (0, listing, '')
            plan = self.helper.install_plan({})
            self.assertNotIn('certbot', plan['components'])
            self.assertIn('nginx', plan['packages'])
            self.assertIn('postgresql17-server', plan['packages'])
            self.assertNotIn('postgresql-server', plan['packages'])
            listing += 'certbot.noarch 3.1 epel\npython3-certbot-nginx.noarch 3.1 epel\n'
            self.assertIn('certbot', self.helper.install_plan({})['components'])
            listing = 'postgresql-server.aarch64 18.7-1.module+el9 AppStream\n'
            self.assertIn('postgresql-server', self.helper.install_plan({})['packages'])
            listing = 'postgresql-server.x86_64 15.18-1 AppStream\n'
            self.assertNotIn('postgresql', self.helper.install_plan({})['components'])
            self.helper.text = lambda args, timeout: (1, '', 'empty cache')
            self.assertIn('certbot', self.helper.install_plan({})['components'])

    def test_opcache_php_versions(self):
        for manager in ('apk', 'zypper'):
            self.helper.manager = lambda: (manager, '/usr/bin/' + manager)
            for minor in (4, 5):
                if manager == 'apk':
                    listing = 'php83-fpm-8.3.2-r0\nphp8%d-fpm-8.%d.0-r0\n' % (minor, minor)
                    prefix = 'php8%d' % minor
                else:
                    listing = '<stream><solvable name="php8-fpm" edition="8.%d.0-1" kind="package"/></stream>' % minor
                    prefix = 'php8'
                self.helper.text = lambda args, timeout: (0, listing, '')
                packages = self.helper.install_plan({'nginx':True, 'certbot':True, 'postgresql':True})['packages']
                self.assertIn(prefix + '-fpm', packages)
                self.assertIn(prefix + '-pgsql', packages)
                self.assertEqual(prefix + '-opcache' in packages, minor < 5)

    def test_hand_made_layouts_and_settings_line(self):
        self.write('etc/nginx/conf.d/gzip.conf', 'gzip on;\ngzip_types text/plain;\n')
        outside = self.write('srv/sites/outside.conf', 'server { server_name outside.example; root /srv/outside; }')
        os.symlink(str(outside), str(self.root / 'etc/nginx/sites-enabled/outside'))
        inside = self.write('etc/nginx/sites-enabled/inside', 'server { listen 80; server_name inside.example; root /srv/inside; }')
        tampered = self.write('etc/nginx/sites-available/bad.conf', '# nito-site {"name":"bad.example","kind":"site","root":"/etc; evil"}\nserver { server_name bad.example; }')
        state = self.helper.nginx_state()
        by_id = {site['id']: site for site in state['sites']}
        self.assertEqual(sorted(by_id), ['bad', 'inside', 'outside'])
        self.assertEqual((by_id['outside']['file'], by_id['outside']['enabled'], by_id['outside']['ports']), ('/srv/sites/outside.conf', True, ['80']))
        self.assertFalse(by_id['bad']['managed'])
        state = self.apply({'kind': 'disable', 'file': '/srv/sites/outside.conf'}, state)
        self.assertFalse(os.path.lexists(self.root / 'etc/nginx/sites-enabled/outside'))
        self.assertTrue(outside.is_file() and 'outside' not in {site['id'] for site in state['sites']})
        state = self.apply({'kind': 'disable', 'file': '/etc/nginx/sites-enabled/inside'}, state)
        self.assertTrue((self.root / 'etc/nginx/sites-available/inside').is_file() and not inside.exists())
        self.assertFalse(next(site for site in state['sites'] if site['id'] == 'inside')['enabled'])
        state = self.apply({'kind': 'enable', 'file': '/etc/nginx/sites-available/inside'}, state)
        self.assertTrue(os.path.islink(self.root / 'etc/nginx/sites-enabled/inside'))
        self.write('etc/nginx/conf.d/api.conf', 'server { server_name api.example; location / { proxy_pass http://127.0.0.1:3000; } }')
        state = self.helper.nginx_state()
        state = self.apply({'kind': 'disable', 'file': '/etc/nginx/conf.d/api.conf'}, state)
        self.assertTrue((self.root / 'etc/nginx/conf.d/api.conf.off').is_file())
        state = self.apply({'kind': 'enable', 'file': '/etc/nginx/conf.d/api.conf.off'}, state)
        self.assertTrue((self.root / 'etc/nginx/conf.d/api.conf').is_file())
        del tampered

    def test_existing_folder_keeps_its_owner_and_expired_certificates_are_marked(self):
        kept = self.root / 'srv/app'
        kept.mkdir(parents=True)
        (kept / 'index.html').write_text('mine')
        self.apply({'kind': 'create', 'name': 'app.example', 'root': '/srv/app'})
        self.assertEqual(self.owned, [])
        self.assertEqual((kept / 'index.html').read_text(), 'mine')
        self.apply({'kind': 'create', 'name': 'fresh.example'})
        self.assertEqual([os.path.relpath(path, self.root) for path in self.owned], ['var/www/fresh.example/html', 'var/www/fresh.example', 'var/www/fresh.example/html/index.html'])
        self.write('etc/letsencrypt/live/app.example/cert.pem', 'x')
        self.helper.text = lambda args, timeout=20: (0, 'notAfter=Jan  5 10:11:12 2020 GMT\nDNS:app.example\n', '') if 'x509' in args else self.query(args, timeout)
        state = self.helper.nginx_state()
        site = next(item for item in state['sites'] if item['id'] == 'app.example')
        self.assertEqual((site['certificate'], site['expires'], site['expired'], site['tls']), ('app.example', '2020-01-05', True, False))
        self.assertEqual(site['expiresAt'], int(datetime.datetime(2020, 1, 5, 10, 11, 12, tzinfo=datetime.timezone.utc).timestamp()))

    def test_own_certificate_edit_and_renewal(self):
        cert = self.write('etc/ssl/own/site.pem', 'cert')
        key = self.write('etc/ssl/own/site.key', 'key')
        self.write('lib/systemd/system/certbot.timer', '[Timer]')
        state = self.helper.nginx_state()
        self.assertFalse(state['renewal'])
        with self.assertRaises(Error) as missing:
            self.apply({'kind': 'create', 'name': 'own.example', 'certificate': 'own', 'ownCertificate': '/etc/ssl/own/site.pem', 'ownKey': '/etc/ssl/own/none.key'})
        self.assertEqual(missing.exception.code, 'invalid')
        state = self.apply({'kind': 'create', 'name': 'own.example', 'certificate': 'own', 'ownCertificate': '/etc/ssl/own/site.pem', 'ownKey': '/etc/ssl/own/site.key'})
        site = next(item for item in state['sites'] if item['id'] == 'own.example')
        self.assertEqual((site['tls'], site['certificate'], site['ownCertificate']), (True, '', '/etc/ssl/own/site.pem'))
        text = (self.root / 'etc/nginx/sites-available/own.example.conf').read_text()
        self.assertIn('ssl_certificate /etc/ssl/own/site.pem;\n    ssl_certificate_key /etc/ssl/own/site.key;', text)
        self.assertIn([ '/usr/sbin/openssl', 'x509', '-in', str(cert), '-noout'], self.calls)
        self.assertIn([ '/usr/sbin/openssl', 'pkey', '-in', str(key), '-noout'], self.calls)
        state = self.apply({'kind': 'edit', 'file': site['file'], 'aliases': ['www.own.example'], 'root': '/var/www/own.example/html', 'php': False, 'certificate': 'keep'}, state)
        site = next(item for item in state['sites'] if item['id'] == 'own.example')
        self.assertEqual((site['names'], site['tls']), (['own.example', 'www.own.example'], True))
        with self.assertRaises(Error) as confirm:
            self.apply({'kind': 'edit', 'file': site['file'], 'aliases': [], 'certificate': 'none'}, state)
        self.assertEqual(confirm.exception.code, 'invalid')
        state = self.apply({'kind': 'edit', 'file': site['file'], 'aliases': [], 'certificate': 'none', 'removeOld': True}, state)
        site = next(item for item in state['sites'] if item['id'] == 'own.example')
        self.assertEqual((site['names'], site['tls'], site.get('ownCertificate', '')), (['own.example'], False, ''))
        self.assertTrue(cert.is_file() and key.is_file())
        self.write('etc/nginx/conf.d/hand.conf', 'server { server_name hand.example; root /srv/hand; }')
        state = self.helper.nginx_state()
        with self.assertRaises(Error) as hand:
            self.apply({'kind': 'edit', 'file': '/etc/nginx/conf.d/hand.conf', 'aliases': [], 'certificate': 'none'}, state)
        self.assertEqual(hand.exception.code, 'blocked')
        self.write('etc/letsencrypt/live/own.example/cert.pem', 'x')
        settings = dict(site['settings'], tls=True, certificate='own.example')
        self.helper.write_site(str(self.root / 'etc/nginx/sites-available/own.example.conf'), self.helper.render(settings))
        state = self.helper.nginx_state()
        state = self.apply({'kind': 'edit', 'file': site['file'], 'aliases': [], 'certificate': 'own', 'ownCertificate': '/etc/ssl/own/site.pem', 'ownKey': '/etc/ssl/own/site.key', 'removeOld': True}, state)
        self.assertIn(['/usr/sbin/certbot', 'delete', '--non-interactive', '--cert-name', 'own.example'], self.calls)
        self.apply({'kind': 'renewal'}, state)
        self.assertIn(['/usr/sbin/systemctl', 'enable', '--now', '--', 'certbot.timer'], self.calls)

    def test_hardening_limits_key_permissions(self):
        key = self.write('etc/ssl/own/site.key', 'key')
        self.write('etc/ssl/own/site.pem', 'cert')
        key.chmod(0o644)
        state = self.apply({'kind': 'create', 'name': 'safe.example', 'certificate': 'own', 'ownCertificate': '/etc/ssl/own/site.pem', 'ownKey': '/etc/ssl/own/site.key'})
        text = (self.root / 'etc/nginx/sites-available/safe.example.conf').read_text()
        for line in ('server_tokens off;', 'client_max_body_size 64m;', 'add_header Strict-Transport-Security "max-age=31536000" always;',
                     'add_header X-Content-Type-Options nosniff always;', 'add_header X-Frame-Options SAMEORIGIN always;',
                     'limit_req zone=nito_requests burst=50 nodelay;', 'limit_conn nito_connections 60;'):
            self.assertIn(line, text)
        limits = self.root / 'etc/nginx/conf.d/nito-limits.conf'
        self.assertIn('limit_req_zone $binary_remote_addr zone=nito_requests:10m rate=20r/s;', limits.read_text())
        self.assertEqual([site['id'] for site in state['sites']], ['safe.example'])
        self.assertEqual(key.stat().st_mode & 0o777, 0o600 if os.getuid() == 0 else 0o640)
        state = self.apply({'kind': 'proxy', 'name': 'app.example', 'upstream': 'http://127.0.0.1:3000'}, state)
        text = (self.root / 'etc/nginx/sites-available/app.example.conf').read_text()
        self.assertIn('add_header X-Content-Type-Options nosniff always;', text)
        self.assertNotIn('X-Frame-Options', text)
        limits.unlink()
        self.answers['test'] = (1, '', 'unknown directive')
        with self.assertRaises(Error):
            self.apply({'kind': 'create', 'name': 'bad.example'}, state)
        self.assertFalse(limits.exists())
        del self.answers['test']

    def test_apt_refresh_before_install(self):
        apt = '/usr/bin/apt-get'
        update = [apt, '-o', 'APT::Update::Error-Mode=any', 'update']
        command = [apt, '-y', '--no-remove', 'install', 'nginx', 'php-fpm']
        other = ['/usr/bin/dnf', '-y', 'install', 'nginx']
        for install, codes, calls in ((command, [100], [update]), (command, [0, 100], [update, command]),
                                      (command, [0, 0], [update, command]), (other, [0], [other])):
            with patch.object(module['subprocess'], 'call', side_effect=codes) as run, \
                    patch.object(self.helper, 'enable_services') as enable, \
                    patch.object(self.helper, 'finish_job', return_value=0) as finish:
                self.assertEqual(self.helper.install_job(json.dumps(install)), int(bool(codes[-1])))
                self.assertEqual([entry[0][0] for entry in run.call_args_list], calls)
                self.assertEqual((enable.called, finish.called), (not codes[-1], not codes[-1]))

    def install_result(self, status=0):
        with patch.object(module['subprocess'], 'call', return_value=status), patch('sys.stdout'):
            return self.helper.install_job(json.dumps(['apt-get', 'install', 'nginx']))

    def test_website_opens_only_required_ports_after_reload(self):
        self.programs.add('ufw')
        rules, changes = ['443/tcp DENY IN Anywhere', '80/udp ALLOW IN Anywhere'], []

        def ufw(args, timeout=20):
            if not args[0].endswith('/ufw'):
                return self.query(args, timeout)
            self.assertIn(['/usr/sbin/systemctl', 'reload', 'nginx.service'], self.calls)
            if args[1] == 'status':
                return 0, 'Status: active\n' + '\n'.join(rules), ''
            self.assertEqual(args[1], 'allow')
            changes.append(args[2])
            rules.append(args[2] + ' ALLOW IN Anywhere')
            return 0, '', ''

        self.helper.text = ufw
        state = self.apply(dict(kind='create', name='first.example'))
        self.assertNotIn('firewallWarning', state)
        self.assertEqual(changes, ['80/tcp'])
        self.apply(dict(kind='create', name='second.example'))
        self.assertEqual(changes, ['80/tcp'])
        rules[:] = ['80/tcp DENY IN Anywhere']
        upload = dict(certificate='upload', uploadCertificate='-----BEGIN CERTIFICATE-----\n' + 'A' * 64 + '\n-----END CERTIFICATE-----\n',
                      uploadKey='-----BEGIN PRIVATE KEY-----\n' + 'B' * 64 + '\n-----END PRIVATE KEY-----\n')
        site = state['sites'][0]['file']
        state = self.apply(dict(kind='edit', file=site, **upload))
        self.assertNotIn('firewallWarning', state)
        self.assertEqual(changes, ['80/tcp', '443/tcp'])
        rules.clear()
        changes.clear()
        self.apply(dict(kind='edit', file=site, certificate='keep'))
        self.apply(dict(kind='removeCertificate', file=site))
        self.apply(dict(kind='disable', file=site))
        self.apply(dict(kind='enable', file=site))
        self.apply(dict(kind='proxy', name='app.example', upstream='http://127.0.0.1:8080'))
        self.assertFalse(changes)
        self.apply(dict(kind='create', name='secure.example', **upload))
        self.assertEqual(changes, ['80/tcp', '443/tcp'])
        self.assertFalse(any('restart' in args for args in self.calls))

    def test_firewall_only_after_nginx_accepts_website(self):
        with patch.object(self.helper, 'open_ports') as ports:
            self.answers['test'] = (1, '', 'bad config')
            with self.assertRaises(Error):
                self.apply(dict(kind='create', name='bad.example'))
            self.answers.clear()
            with patch.object(self.helper, 'changed', side_effect=Error('reload failed')):
                with self.assertRaises(Error):
                    self.apply(dict(kind='create', name='other.example'))
            ports.assert_not_called()
            self.active = False
            self.apply(dict(kind='create', name='start.example'))
            self.assertIn(['/usr/sbin/systemctl', 'enable', '--now', 'nginx.service'], self.calls)
            ports.assert_called_once_with((80,))

    def test_website_respects_ipv6_ranges_and_denials(self):
        self.programs.add('ufw')
        self.write('proc/net/if_inet6', '::1')
        rules = ['79:81/tcp ALLOW Anywhere']
        added = []

        def ufw(args, timeout=20):
            if not args[0].endswith('/ufw'):
                return self.query(args, timeout)
            if args[1] == 'status':
                return 0, 'Status: active\n' + '\n'.join(rules), ''
            added.append(args[1:])
            rules.append('80/tcp (v6) ALLOW IN Anywhere (v6)')
            return 0, '', ''

        self.helper.text = ufw
        self.apply(dict(kind='create', name='dual.example'))
        self.apply(dict(kind='create', name='more.example'))
        self.assertEqual(added, [['allow', 'from', '::/0', 'to', 'any', 'port', '80', 'proto', 'tcp']])
        added.clear()
        rules[:] = ['80/tcp (v6) ALLOW IN Anywhere (v6)']
        self.assertEqual(self.helper.ufw_missing('/usr/sbin/ufw', (80,)), {80: '0.0.0.0/0'})
        rules[:] = ['Nginx Full ALLOW Anywhere', 'Nginx HTTP (v6) REJECT Anywhere (v6)']
        state = self.apply(dict(kind='create', name='denied.example'))
        self.assertTrue(state['ok'] and state['firewallWarning'])
        self.assertIn('denied.example', [site['name'] for site in state['sites']])
        rules[:] = ['Nginx HTTP ALLOW Anywhere']
        self.write('etc/default/ufw', 'IPV6=no\n')
        self.apply(dict(kind='create', name='v4.example'))
        rules.clear()
        self.write('etc/default/ufw', 'DEFAULT_INPUT_POLICY="ACCEPT"\n')
        self.apply(dict(kind='create', name='open.example'))
        self.assertFalse(added)

    def test_certificate_job_opens_https_only_after_success(self):
        site = self.apply(dict(kind='create', name='shop.example'))['sites'][0]
        task = json.dumps(dict(command=['certbot'], file=site['file'], managed=True))
        with patch.object(module['subprocess'], 'call', return_value=1) as certbot, patch('sys.stdout'), patch.object(self.helper, 'open_ports') as ports:
            self.assertEqual(self.helper.certificate_job(task), 1)
            certbot.return_value = 0
            self.assertEqual(self.helper.certificate_job(task), 1)
            self.write('etc/letsencrypt/live/shop.example/cert.pem', 'cert')
            self.answers['test'] = (1, '', 'bad config')
            self.assertEqual(self.helper.certificate_job(task), 1)
            ports.assert_not_called()
            self.answers.clear()
            self.assertEqual(self.helper.certificate_job(task), 0)
            ports.assert_called_once_with((443,))
            self.assertTrue(self.helper.nginx_state()['sites'][0]['tls'])
            ports.reset_mock()
            ports.side_effect = Error('not permitted')
            self.assertEqual(self.helper.certificate_job(json.dumps(dict(command=['certbot', '--nginx'], managed=False))), 20)
            ports.assert_called_once_with((443,))

    def test_install_opens_missing_ufw_ports_once(self):
        self.programs.add('ufw')
        added = []
        rules = ['22/tcp ALLOW Anywhere', '80/tcp ALLOW IN Anywhere', '443/udp ALLOW Anywhere']
        def ufw(args, timeout=20):
            if args[0].endswith('/ufw'):
                if args[1] == 'status':
                    return 0, 'Status: active\n' + '\n'.join(rules), ''
                self.assertEqual(args[1], 'allow')
                added.append(args[2])
                rules.append(args[2] + ' ALLOW Anywhere')
                return 0, 'Rule added', ''
            return self.query(args, timeout)
        self.helper.text = ufw
        self.helper.nginx_state()
        with self.assertRaises(Error):
            self.apply({'kind': 'ports'})
        self.assertEqual(self.install_result(1), 1)
        self.assertFalse(added)
        self.assertEqual(self.install_result(), 0)
        self.assertEqual(self.install_result(), 0)
        self.assertEqual(added, ['443/tcp'])
        rules[:] = ['80,443/tcp ALLOW Anywhere']
        self.assertEqual(self.install_result(), 0)
        self.assertEqual(added, ['443/tcp'])
        rules[:] = ['80/tcp DENY Anywhere']
        self.assertEqual(self.install_result(), 20)
        self.assertEqual(added, ['443/tcp'])
        rules[:] = ['443/tcp (v6) DENY IN Anywhere (v6)']
        self.assertEqual(self.install_result(), 20)
        self.assertEqual(added, ['443/tcp'])
        rules[:] = ['22/tcp ALLOW Anywhere']
        added.clear()
        self.assertEqual(self.install_result(), 0)
        self.assertEqual(added, ['80/tcp', '443/tcp'])

    def test_install_firewalld_no_reload(self):
        self.programs.add('firewall-cmd')
        changes = []
        def firewall(args, timeout=20):
            if not args[0].endswith('/firewall-cmd'):
                return self.query(args, timeout)
            if args[-1] == '--state':
                return 0, 'running', ''
            if args[-1] == '--list-all':
                if '--permanent' in args:
                    return 0, 'public\n  services: ssh\n  ports: 22/tcp 440-445/tcp\n', ''
                return 0, 'public (active)\n  services: ssh http\n  ports: 22/tcp 443/udp\n', ''
            changes.append(args[1:])
            return 0, 'success', ''
        self.helper.text = firewall
        self.assertEqual(self.install_result(), 0)
        self.assertEqual(changes, [['--add-port=443/tcp'], ['--permanent', '--add-port=80/tcp']])
        changes.clear()
        self.apply(dict(kind='create', name='firewalld.example'))
        self.assertEqual(changes, [['--permanent', '--add-port=80/tcp']])

    def test_firewalld_guards_both_configurations(self):
        self.programs.add('firewall-cmd')
        zone = 'public\n  services: ssh\n  ports: \n'
        extra = '  rich rules:\n    rule port port="80" protocol="tcp" reject\n'

        def firewall(args, timeout=20):
            if not args[0].endswith('/firewall-cmd'):
                return self.query(args, timeout)
            if args[-1] == '--state':
                return 0, 'running', ''
            self.assertEqual(args[-1], '--list-all')
            return 0, zone + (extra if '--permanent' in args else ''), ''

        self.helper.text = firewall
        self.assertTrue(self.apply(dict(kind='create', name='blocked.example'))['firewallWarning'])
        zone, extra = zone + '  target: ACCEPT\n', ''
        self.assertNotIn('firewallWarning', self.apply(dict(kind='create', name='trusted.example')))
        zone = 'no zone'
        self.assertTrue(self.apply(dict(kind='create', name='unreadable.example'))['firewallWarning'])

    def test_install_ignores_absent_inactive_and_unmanaged_firewalls(self):
        self.assertEqual(self.install_result(), 0)
        self.programs.add('ufw')
        for kind, active in [('ufw', False), ('firewalld', False), ('nftables', True), ('iptables', True), ('none', False)]:
            self.helper.firewall_kind = lambda: (kind, active)
            self.assertEqual(self.install_result(), 0)
        self.assertFalse(any(args[0].endswith(('ufw','firewall-cmd','nft','iptables')) for args in self.calls))

    def test_install_reports_firewall_failure(self):
        self.programs.add('ufw')
        self.helper.text = lambda args, timeout=20: (1, '', 'not permitted') if 'allow' in args else (0, 'Status: active', '')
        self.assertEqual(self.install_result(), 20)

    def test_limits_of_names_addresses_and_email(self):
        with self.assertRaises(Error) as long_name:
            self.apply({'kind': 'create', 'name': 'a' * 39 + '.com'})
        self.assertEqual(long_name.exception.code, 'invalid')
        name = 'a' * 38 + '.com'
        state = self.apply({'kind': 'create', 'name': name, 'aliases': ['www.' + name]})
        self.assertEqual(state['sites'][0]['names'], [name, 'www.' + name])
        self.assertNotIn('server_names_hash_bucket_size', (self.root / 'etc/nginx/conf.d/nito-limits.conf').read_text())
        for upstream in ('http://a..b', 'http://.a', 'http://-a.b:80', 'http://a.b:0', 'http://a b'):
            with self.assertRaises(Error) as bad:
                self.apply({'kind': 'proxy', 'name': 'app.example', 'upstream': upstream}, state)
            self.assertEqual(bad.exception.code, 'invalid')
        self.assertTrue(self.helper.valid_host('http://[::1]:9443/x') and self.helper.valid_host('http://a-b.c:80/'))
        site = state['sites'][0]
        for email in ('admin', 'a@b', 'a"b@example.com', 'a@b..c.com', 'a@-b.com'):
            with self.assertRaises(Error) as mail:
                self.apply({'kind': 'certificate', 'file': site['file'], 'email': email}, self.helper.nginx_state())
            self.assertEqual((mail.exception.code, str(mail.exception)), ('invalid', 'Enter a valid email address or leave it empty.'))

    def test_other_distributions_tcp_php_selinux_alpine_and_openrc(self):
        self.write('etc/php83/php-fpm.d/www.conf', '[www]\nuser = nobody\nlisten = 127.0.0.1:9000\n')
        self.write('usr/sbin/php-fpm83', '')
        self.assertEqual(self.helper.php_socket(), '127.0.0.1:9000')
        state = self.apply({'kind': 'create', 'name': 'tcp.example', 'php': True})
        site = next(item for item in state['sites'] if item['id'] == 'tcp.example')
        self.assertEqual((site['settings']['php'], site.get('phpMissing')), ('127.0.0.1:9000', None))
        self.assertIn('fastcgi_pass 127.0.0.1:9000;', (self.root / 'etc/nginx/sites-available/tcp.example.conf').read_text())
        self.write('sys/fs/selinux/enforce', '1')
        self.programs.update({'semanage', 'restorecon', 'setsebool'})
        self.calls.clear()
        state = self.apply({'kind': 'create', 'name': 'label.example', 'root': '/data/sites/label'}, state)
        self.assertIn(['/usr/sbin/semanage', 'fcontext', '-a', '-t', 'httpd_sys_content_t', '/data/sites/label(/.*)?'], self.calls)
        self.assertIn(['/usr/sbin/restorecon', '-R', '/data/sites/label'], self.calls)
        self.calls.clear()
        state = self.apply({'kind': 'create', 'name': 'inside.example'}, state)
        self.assertFalse(any('semanage' in call[0] or 'restorecon' in call[0] for call in self.calls))
        state = self.apply({'kind': 'proxy', 'name': 'app.example', 'upstream': 'http://127.0.0.1:3000'}, state)
        self.assertIn(['/usr/sbin/setsebool', '-P', 'httpd_can_network_connect', 'on'], self.calls)
        self.programs.add('apk')
        self.helper.manager = lambda: ('apk', '/sbin/apk')
        self.answers['search'] = (0, 'php82-fpm-8.2.20-r0\nphp83-fpm-8.3.8-r0\nphp83-fpm-doc-8.3.8-r0\n', '')
        plan = self.helper.install_plan({'nginx': True, 'php': False, 'certbot': True, 'postgresql': True})
        self.assertEqual(plan['packages'][:3], ['php83-fpm', 'php83-opcache', 'php83-pgsql'])
        self.assertEqual(plan['command'][:4], ['/sbin/apk', '--wait', '3600', 'add'])
        self.programs.update({'rc-update', 'rc-service'})
        self.programs.discard('systemctl')
        self.write('etc/init.d/php-fpm83', '')
        self.calls.clear()
        self.helper.enable_services()
        self.assertIn(['/usr/sbin/rc-update', 'add', 'php-fpm83', 'default'], self.calls)
        self.assertIn(['/usr/sbin/rc-service', 'nginx', 'start'], self.calls)

    def test_failed_key_write_keeps_previous_pair(self):
        action = dict(uploadCertificate='-----BEGIN CERTIFICATE-----\n' + 'C' * 64 + '\n-----END CERTIFICATE-----\n',
                      uploadKey='-----BEGIN PRIVATE KEY-----\n' + 'K' * 64 + '\n-----END PRIVATE KEY-----\n')
        folder = self.root / 'etc/ssl/nito/up.example'
        folder.mkdir(parents=True)
        for name in ('certificate.pem', 'key.pem'):
            (folder / name).write_text('previous')
        original = os.replace
        def replace(source, target):
            if Path(target).name == 'key.pem':
                raise OSError('key')
            original(source, target)
        with patch.object(os, 'replace', replace), self.assertRaises(OSError):
            self.helper.store_upload(action, 'up.example')
        self.assertEqual({p.name: p.read_text() for p in folder.iterdir()}, {'certificate.pem': 'previous', 'key.pem': 'previous'})

    def test_failed_site_write_restores_mail(self):
        self.php_pool()
        state = self.apply(dict(kind='create', name='example.com', php=True))
        site = next(item for item in state['sites'] if item['id'] == 'example.com')
        smtp = dict(mode='smtp', sender='web@example.com', user='web', host='smtp.example.com', port=587, security='starttls', password='password')
        with patch.object(os, 'fchown'), patch.object(self.helper, 'write_site', side_effect=OSError('site')), self.assertRaises(OSError):
            self.apply(dict(kind='edit', file=site['file'], mail=smtp, php=True, aliases=[], certificate='none'))
        for path in self.helper.mail_files('example.com'):
            self.assertFalse(os.path.lexists(path))

    def test_attach_server_files(self):
        self.write('etc/ssl/own/site.pem', 'cert')
        key = self.write('etc/ssl/own/site.key', 'key')
        before = self.apply(dict(kind='create', name='files.example'))
        site = next(s for s in before['sites'] if s['name'] == 'files.example')
        action = dict(kind='attachCertificate', file=site['file'], certificate='own',
                      ownCertificate='/etc/ssl/own/site.pem', ownKey='/etc/ssl/own/site.key')
        for change in (dict(uploadKey='key'), dict(ownKey='/etc/../key'), dict(ownKey='/missing.key')):
            with self.assertRaises(Error):
                self.apply(dict(action, **change), before)
        after = self.apply(action)
        secured = next(s for s in after['sites'] if s['name'] == 'files.example')
        self.assertTrue(secured['tls'] and after['portsLocked'])
        self.assertEqual(secured['settings']['ownKey'], action['ownKey'])
        self.apply(dict(kind='removeCertificate', file=site['file']), after)
        self.assertTrue(key.exists())

    def test_attach_certificate(self):
        self.programs.discard('certbot')
        cert = '-----BEGIN CERTIFICATE-----\n' + 'A' * 64 + '\n-----END CERTIFICATE-----\n'
        key = '-----BEGIN PRIVATE KEY-----\n' + 'B' * 64 + '\n-----END PRIVATE KEY-----\n'
        for kind in ('create', 'proxy'):
            name = kind + '.example'
            create = dict(kind=kind, name=name, aliases=['www.' + name])
            if kind == 'proxy':
                create.update(upstream='http://127.0.0.1:3100', websocket=True)
            before = self.apply(create)
            site = next(s for s in before['sites'] if s['name'] == name)
            path = self.root / site['file'].lstrip('/')
            saved = path.read_bytes()
            folder = self.root / 'etc/ssl/nito' / name
            action = dict(kind='attachCertificate', file=site['file'], certificate='upload',
                          uploadCertificate=cert + cert, uploadKey=key, allowHttp=kind == 'proxy')
            for other in (dict(uploadCertificate=cert + key), dict(allowHttp=1), dict(removeOld=True)):
                with self.assertRaises(Error):
                    self.apply(dict(action, **other), before)
            self.answers['test'] = (1, '', 'bad config')
            with self.assertRaises(Error):
                self.apply(action, before)
            self.answers.pop('test')
            self.assertEqual(path.read_bytes(), saved)
            self.assertFalse(folder.exists())
            after = self.apply(action)
            new = next(s for s in after['sites'] if s['name'] == name)
            self.assertTrue(new['tls'] and after['portsLocked'])
            self.assertEqual(new['settings'], dict(site['settings'], tls=True, allowHttp=kind == 'proxy',
                ownCertificate='/etc/ssl/nito/'+name+'/certificate.pem', ownKey='/etc/ssl/nito/'+name+'/key.pem'))
            self.assertEqual((folder/'key.pem').stat().st_mode & 0o777, 0o600)
            self.assertNotIn(key, str(after))
            with self.assertRaises(Error):
                self.apply(action, after)
            self.apply(dict(kind='removeCertificate', file=site['file']), after)
            self.assertFalse(folder.exists())
            path.write_bytes(saved + b'\n# custom\n')
            with self.assertRaises(Error):
                self.apply(action)
            self.assertEqual(path.read_bytes(), saved + b'\n# custom\n')

    def test_upload_text_edit_sha_and_job_output(self):
        certificate = '-----BEGIN CERTIFICATE-----\n' + 'A' * 64 + '\n-----END CERTIFICATE-----\n'
        key = '-----BEGIN PRIVATE KEY-----\n' + 'B' * 64 + '\n-----END PRIVATE KEY-----\n'
        state = self.apply({'kind': 'create', 'name': 'up.example', 'certificate': 'upload', 'uploadCertificate': certificate, 'uploadKey': key})
        folder = self.root / 'etc/ssl/nito/up.example'
        self.assertEqual(((folder / 'certificate.pem').stat().st_mode & 0o777, (folder / 'key.pem').stat().st_mode & 0o777), (0o644, 0o600))
        self.assertEqual(len([path for path in self.owned if path.startswith(str(folder))]), 2)
        site = next(item for item in state['sites'] if item['id'] == 'up.example')
        self.assertEqual((site['settings']['ownCertificate'], site['settings']['ownKey']), ('/etc/ssl/nito/up.example/certificate.pem', '/etc/ssl/nito/up.example/key.pem'))
        self.assertFalse(site['edited'])
        text = (self.root / 'etc/nginx/sites-available/up.example.conf').read_text()
        self.assertIn('ssl_certificate_key /etc/ssl/nito/up.example/key.pem;', text)
        self.assertIn('"sha":"', text.split('\n', 1)[0])
        for upload in ({'uploadCertificate': 'x', 'uploadKey': key}, {'uploadCertificate': certificate, 'uploadKey': key.replace('PRIVATE', 'ENCRYPTED PRIVATE')}):
            with self.assertRaises(Error) as bad:
                self.apply(dict({'kind': 'create', 'name': 'bad.example', 'certificate': 'upload'}, **upload), state)
            self.assertEqual(bad.exception.code, 'invalid')
        original = self.helper.text
        self.helper.text = lambda args, timeout=20: (0, 'other', '') if args[-1] == '-pubout' else original(args, timeout)
        with self.assertRaises(Error) as other:
            self.apply({'kind': 'create', 'name': 'bad.example', 'certificate': 'upload', 'uploadCertificate': certificate, 'uploadKey': key}, state)
        self.assertEqual(str(other.exception), 'The key file does not belong to the certificate.')
        self.helper.text = original
        self.assertFalse((self.root / 'etc/ssl/nito/bad.example').exists())
        with self.assertRaises(Error):
            self.apply({'kind': 'edit', 'file': site['file'], 'certificate': 'upload', 'uploadCertificate': certificate, 'uploadKey': key}, state)
        state = self.apply({'kind': 'edit', 'file': site['file'], 'certificate': 'none', 'removeOld': True}, state)
        self.assertFalse(folder.exists())
        path = self.root / 'etc/nginx/sites-available/up.example.conf'
        path.write_text(path.read_text().replace('client_max_body_size 64m;', 'client_max_body_size 1g;'))
        state = self.helper.nginx_state()
        site = next(item for item in state['sites'] if item['id'] == 'up.example')
        self.assertTrue(site['edited'])
        first, _, rest = path.read_text().partition('\n')
        plain = json.loads(first[len('# nito-site '):]); plain.pop('sha')
        path.write_text('# nito-site ' + json.dumps(plain) + '\n' + rest)
        self.assertTrue(next(item for item in self.helper.nginx_state()['sites'] if item['id'] == 'up.example')['edited'])
        state = self.helper.handle_nginx({'op': 'inspect', 'source': site['file']})
        source = state['source']
        self.assertEqual(source['text'], path.read_text())
        path.chmod(0o640)
        changed = source['text'].replace('1g;', '2g;')
        state = self.apply({'kind': 'text', 'file': site['file'], 'text': changed, 'digest': source['digest']}, state)
        self.assertEqual((path.read_text(), path.stat().st_mode & 0o777), (changed, 0o640))
        with self.assertRaises(Error) as stale:
            self.apply({'kind': 'text', 'file': site['file'], 'text': 'x', 'digest': source['digest']}, state)
        self.assertEqual(stale.exception.code, 'changed')
        digest = self.helper.handle_nginx({'op': 'inspect', 'source': site['file']})['source']['digest']
        self.answers['test'] = (1, '', 'unknown directive')
        with self.assertRaises(Error):
            self.apply({'kind': 'text', 'file': site['file'], 'text': 'broken;', 'digest': digest})
        del self.answers['test']
        self.assertEqual(path.read_text(), changed)
        with self.assertRaises(Error) as control:
            self.apply({'kind': 'text', 'file': site['file'], 'text': 'a\x00b', 'digest': digest})
        self.assertEqual(control.exception.code, 'invalid')
        calls = []
        self.helper.job = lambda request=None: calls.append(request) or None
        self.helper.handle_nginx({'op': 'inspect', 'logOffset': 0, 'logId': ''})
        self.assertEqual(calls[-1], {'op': 'inspect', 'logOffset': 0, 'logId': ''})

    def ports(self, http=8080, https=8443, state=None):
        return self.apply({'kind': 'ports', 'httpPort': http, 'httpsPort': https}, state)

    def test_ports_rewrite_managed_sites_preserve_shared_default(self):
        self.write('proc/net/if_inet6', 'lo\n')
        self.write('etc/nginx/conf.d/manual.conf', 'server { listen 80; server_name manual.example; }')
        first = self.apply({'kind': 'create', 'name': 'site.example'})['sites']
        site = next(i for i in first if i['managed'])
        self.apply({'kind': 'disable', 'file': site['file']})
        self.apply({'kind': 'proxy', 'name': 'api.example', 'upstream': 'http://127.0.0.1:3000'})
        self.helper.tcp_ports = lambda: {80, self.helper.web_ports()[0]}
        before = self.helper.nginx_state()
        self.assertFalse(before['portsLocked'])
        state = self.ports(state=before)
        self.assertEqual(state['keptPorts'], [80])
        self.assertEqual((state['httpPort'], state['httpsPort']), (8080, 8443))
        self.assertNotEqual(before['snapshot'], state['snapshot'])
        for item in state['sites']:
            if item['managed']:
                self.assertEqual(item['ports'], ['8080'])
                self.assertFalse(item['edited'])
                self.assertEqual(item['enabled'], item['kind'] == 'proxy')
                self.assertIn('listen [::]:8080;', self.helper.site_text(item)['text'])
            else:
                self.assertEqual(item['ports'], ['80'])
        with self.assertRaises(Error):
            self.ports(8100, 8500, before)
        with self.assertRaises(Error):
            self.ports(3000, 8443)
        state = self.apply({'kind': 'create', 'name': 'next.example'})
        self.assertEqual(next(i for i in state['sites'] if i['id'] == 'next.example')['ports'], ['8080'])
        path = self.root / site['file'].lstrip('/')
        path.write_text(path.read_text() + '\n')
        with self.assertRaises(Error):
            self.ports(8100, 8500)
        self.assertEqual(self.helper.web_ports(), (8080, 8443))

    def test_ports_reject_busy_invalid_ssh_and_unsafe_files(self):
        self.helper.port = 2022
        self.write('proc/net/tcp', 'sl local_address rem_address st\n0: 00000000:1F90 00000000:0000 0A\n')
        self.write('proc/net/tcp6', 'sl local_address rem_address st\n0: 00000000000000000000000000000000:20FB 00:0000 0A\n')
        self.assertEqual(self.helper.tcp_ports(), {8080, 8443})
        for first, second in [(0, 443), (80, 65536), (22, 443), (2022, 443), (True, 443), ('80', 443),
                              (8080, 443), (80, 8443), (80, 80), (80, 443)]:
            with self.assertRaises(Error):
                self.ports(first, second)
        self.assertEqual(self.helper.web_ports(), (80, 443))
        path = self.root / module['WEB_PORTS']
        path.symlink_to(self.write('outside', '[80, 443]'))
        with self.assertRaises(Error):
            self.ports(8081, 8444)
        self.assertEqual(path.read_text(), '[80, 443]')

    def test_ports_lock_inactive_expired_and_unlisted_certificates(self):
        before = self.helper.nginx_state()
        self.helper.tcp_ports = lambda: set()
        for name in ('etc/letsencrypt/renewal/old.conf', 'etc/letsencrypt/live/old/cert.pem',
                     'etc/letsencrypt/archive/old/cert1.pem', module['UPLOADS'] + '/orphan/certificate.pem'):
            path = self.write(name, 'expired')
            self.assertTrue(self.helper.nginx_state()['portsLocked'])
            for state in (before, None):
                with self.assertRaises(Error):
                    self.ports(state=state)
            path.unlink()
            path.parent.rmdir()
        path = self.write('etc/nginx/sites-available/off.conf', HAND_SITE)
        state = self.helper.nginx_state()
        self.assertTrue(state['portsLocked'])
        self.assertFalse(state['sites'][0]['enabled'])
        with self.assertRaises(Error):
            self.ports()
        source = self.helper.site_text(state['sites'][0])
        with self.assertRaises(Error):
            self.apply(dict(source, kind='text', text=HAND_SITE.replace('listen 80;', 'listen 8080;')))
        self.assertEqual(path.read_text(), HAND_SITE)
        path.unlink()
        for result in ((0, 'http { server { ssl_certificate /other/cert; } }', ''), (1, '', 'error')):
            self.helper.text = lambda args, timeout=20: result if '-T' in args else self.query(args, timeout)
            self.assertTrue(self.helper.nginx_state()['portsLocked'])
            with self.assertRaises(Error):
                self.ports()
        self.assertFalse((self.root / module['WEB_PORTS']).exists())

    def test_http_and_https_are_reversible(self):
        self.helper.tcp_ports = lambda: set()
        self.ports()
        cert = self.write('etc/ssl/own/site.pem', 'cert')
        key = self.write('etc/ssl/own/site.key', 'key')
        own = {'certificate': 'own', 'ownCertificate': '/etc/ssl/own/site.pem', 'ownKey': '/etc/ssl/own/site.key'}
        state = self.apply(dict(own, kind='create', name='both.example'))
        site = state['sites'][0]
        self.assertTrue(state['portsLocked'])
        path = self.root / site['file'].lstrip('/')
        self.assertIn('return 301 https://$host:8443$request_uri;', path.read_text())
        self.assertEqual(site['ports'], ['8080', '8443'])
        with self.assertRaises(Error):
            self.ports(80, 443)
        for allow in (True, False, True):
            state = self.apply({'kind': 'edit', 'file': site['file'], 'certificate': 'keep', 'allowHttp': allow})
            saved = state['sites'][0]
            self.assertEqual(saved['settings']['allowHttp'], allow)
            self.assertTrue(saved['tls'] and state['portsLocked'] and not saved['edited'])
            self.assertEqual(saved['ownCertificate'], own['ownCertificate'])
            body = path.read_text()
            self.assertEqual(body.count('location ^~ /.well-known/acme-challenge/'), 2)
            self.assertEqual(body.count('try_files $uri $uri/ =404;'), 2 if allow else 1)
            self.assertEqual('return 301 ' in body, not allow)
            self.assertIn('max-age=0', body)
        self.assertEqual((cert.read_text(), key.read_text()), ('cert', 'key'))
        with self.assertRaises(Error):
            self.apply({'kind': 'edit', 'file': site['file'], 'certificate': 'keep', 'allowHttp': 'false'})
        with self.assertRaises(Error):
            self.apply({'kind': 'create', 'name': 'bad.example', 'allowHttp': True})

    def test_ports_require_public_http_for_acme(self):
        self.helper.tcp_ports = lambda: set()
        self.ports()
        state = self.apply({'kind': 'create', 'name': 'app.example'})
        action = {'kind': 'certificate', 'file': state['sites'][0]['file']}
        started = []
        self.helper.begin_task = lambda name, manager, command: started.append(json.loads(command[4]))
        for value in (False, 'true', 1):
            with self.assertRaises(Error):
                self.apply(dict(action, forwarded80=value))
        self.assertFalse(started)
        self.apply(dict(action, forwarded80=True))
        self.assertIn('--webroot', started[0]['command'])

    def test_ports_ufw_rollback_and_unrelated_rules(self):
        self.apply({'kind': 'create', 'name': 'rollback.example'})
        self.helper.tcp_ports = lambda: {self.helper.web_ports()[0]}
        self.programs.add('ufw')
        path = self.root / 'etc/nginx/sites-available/rollback.example.conf'
        original = path.read_bytes()
        rules = {80, 443, 22}
        events = []
        reject = True
        def firewall(args, timeout=20):
            if not args[0].endswith('/ufw'):
                return self.query(args, timeout)
            if args[1] == 'status':
                return 0, 'Status: active\n' + ''.join('%d/tcp ALLOW Anywhere\n' % p for p in rules), ''
            port = int(args[args.index('port')+1] if 'port' in args else args[-1].split('/')[0])
            add = 'delete' not in args
            events.append((add, port))
            if reject and not add and port == 443:
                return 1, '', 'failure'
            (rules.add if add else rules.remove)(port)
            return 0, 'ok', ''
        self.helper.text = firewall
        with self.assertRaises(Error):
            self.ports()
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(rules, {80, 443, 22})
        self.assertEqual(self.helper.web_ports(), (80, 443))
        reject = False
        events.clear()
        self.ports()
        self.assertEqual(events, [(True, 8080), (True, 8443), (False, 80), (False, 443)])
        self.assertEqual(rules, {8080, 8443, 22})
        self.assertIn('listen 8080;', path.read_text())

    def test_ports_firewalld_runtime_and_permanent(self):
        self.helper.tcp_ports = lambda: set()
        self.programs.add('firewall-cmd')
        sets = [{80, 443, 22}, {80, 443, 22}]
        zones = 'public\n  interfaces: eth0\ninternal\n  interfaces: eth1\n'
        def firewall(args, timeout=20):
            if not args[0].endswith('/firewall-cmd'):
                return self.query(args, timeout)
            if args[-1] == '--get-active-zones':
                return 0, zones, ''
            if args[-1] != '--state':
                self.assertIn('--zone=public', args)
            rules = sets['--permanent' in args]
            ports = ' '.join('%d/tcp' % port for port in rules)
            if args[-1] == '--list-all':
                return 0, 'public\n  services: http ssh\n  ports: ' + ports + '\n', ''
            if args[-1] == '--list-ports':
                return 0, ports, ''
            if '-port=' in args[-1]:
                port = int(args[-1].split('=')[1].split('/')[0])
                (rules.add if '--add-port' in args[-1] else rules.remove)(port)
            return 0, 'running', ''
        self.helper.text = firewall
        with self.assertRaises(Error):
            self.ports()
        self.assertEqual(sets, [{80, 443, 22}] * 2)
        self.assertEqual(self.helper.web_ports(), (80, 443))
        zones = 'public\n  interfaces: eth0\n'
        state = self.ports()
        self.assertEqual(state['keptPorts'], [80])
        self.assertEqual(sets, [{8080, 8443, 22}] * 2)

    def test_ports_nginx_rejection_restores_files(self):
        site = self.apply({'kind': 'create', 'name': 'rollback.example'})['sites'][0]
        self.helper.tcp_ports = lambda: {80}
        path = self.root / site['file'].lstrip('/')
        initial = path.read_bytes()
        self.helper.nginx_test = lambda: (1, '', 'bad config') if 'listen 8080;' in path.read_text() else (0, '', '')
        with self.assertRaises(Error):
            self.ports()
        self.assertEqual(path.read_bytes(), initial)
        self.assertEqual(self.helper.web_ports(), (80, 443))

    def test_source_size_and_messages(self):
        source = (SRC / 'server_nginx_remote.py').read_text()
        self.assertLess(len(source.encode()), 144 * 1024)
        self.assertLess(len(topic), 80 * 1024)
        self.assertLessEqual(len(module['source_code']().encode()) + 8192, 144 * 1024)
        self.assertLess(len(self.helper.runner('install_job', '[]')[3].encode()), 122880)
        self.assertFalse(any(chr(code) in source for code in (0x2013, 0x2014)))

    def test_uninstall(self):
        self.programs |= {'dpkg-query'}
        self.apply({'kind': 'create', 'name': 'example.com'})
        self.apply({'kind': 'create', 'name': 'mail.example.org'})
        hand = self.write('etc/nginx/sites-available/shop', HAND_SITE)
        os.symlink(str(hand), str(self.root / 'etc/nginx/sites-enabled/shop'))
        for name in ('example.com', 'mail.example.org'):
            self.write('etc/letsencrypt/live/%s/cert.pem' % name, 'x')
            text = (self.root / ('etc/nginx/sites-available/%s.conf' % name)).read_text()
            (self.root / ('etc/nginx/sites-available/%s.conf' % name)).write_text(
                text.replace('\n    server_name ', '\n    ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;\n    server_name ' % name, 1))
        self.write('etc/postfix/main.cf', 'smtpd_tls_cert_file = /etc/letsencrypt/live/mail.example.org/fullchain.pem\n')
        query = self.query
        purged = []

        def answer(args, timeout=20):
            name = os.path.basename(args[0])
            if name == 'dpkg-query':
                return (0, 'ii ', '') if args[-1] in ('nginx', 'nginx-common', 'certbot', 'python3-certbot-nginx') else (1, '', '')
            if name == 'apt-get' and args[1] == '-s':
                return 0, ''.join('Purg %s [1]\n' % item for item in purged or ['nginx', 'nginx-common', 'libnginx-mod-http-geoip2', 'certbot']), ''
            return query(args, timeout)
        self.helper.text = answer
        jobs = []
        self.helper.package_job = lambda manager, kind, arguments, holder=None: jobs.append((manager, arguments))
        self.helper.holder = lambda manager: None
        self.helper.manager_busy = lambda manager: False
        purged.extend(['nginx', 'php8.4-fpm'])
        with self.assertRaises(Error) as refused:
            self.apply({'kind': 'uninstall', 'deleteFolders': True})
        self.assertEqual(refused.exception.detail, 'php8.4-fpm')
        purged.clear()
        self.apply({'kind': 'uninstall', 'deleteFolders': True})
        task = json.loads(jobs[-1][1][-1])
        self.assertEqual(task['command'][-3:], ['purge', 'nginx', 'nginx-common'])
        self.assertEqual(sorted(task['sites']), ['/etc/nginx/sites-available/example.com.conf', '/etc/nginx/sites-available/mail.example.org.conf',
                                                 '/etc/nginx/sites-available/shop'])
        task['command'] = ['/bin/true']
        commands = []
        original = subprocess.call
        subprocess.call = lambda args, **kwargs: commands.append(args) or 0
        self.addCleanup(setattr, subprocess, 'call', original)
        sites = {site['id']: site.get('certificate') for site in self.helper.nginx_state()['sites']}
        self.assertEqual((sites['example.com'], sites['mail.example.org']), ('example.com', 'mail.example.org'))
        self.assertEqual(self.helper.uninstall_job(json.dumps(task)), 0)
        revoked = [args for args in commands if 'revoke' in args]
        self.assertEqual([args[args.index('--cert-name') + 1] for args in revoked], ['example.com'])
        self.assertFalse(any('mail.example.org' in args for args in commands))
        self.assertEqual(commands[-1], ['/bin/true'])
        for name in ('etc/nginx/sites-available/example.com.conf', 'etc/nginx/sites-enabled/example.com.conf', 'etc/nginx/sites-available/shop',
                     'etc/nginx/sites-enabled/shop', 'var/www/example.com'):
            self.assertFalse(os.path.lexists(self.root / name), name)
        self.assertTrue((self.root / 'etc/nginx/nginx.conf').exists())

if __name__ == '__main__':
    unittest.main()
