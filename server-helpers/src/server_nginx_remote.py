import calendar
from contextlib import ExitStack
import glob
import shutil
import socket
import tempfile
import zlib

JOB_DIRECTORY = 'run/nito-nginx'
NGINX_DIR = 'etc/nginx'
WEB_PORTS = NGINX_DIR + '/.nito-web-ports.json'
PORT_LOCK = 'Web ports cannot be changed while a certificate exists.'
PORT_BUSY = 'Choose two different free TCP ports. The SSH port is reserved.'
PORT_UNSAFE = 'The server operation could not be completed safely.'
WEB_ROOT = 'var/www'
LETSENCRYPT = 'etc/letsencrypt'
WEB_RULE_ERROR = 'The firewall did not accept the rule for HTTP or HTTPS.'
TLS_CIPHERS = ('ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:'
               'ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:'
               'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256')
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?!-)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z')
UPSTREAM = re.compile(r'https?://(\[[0-9a-fA-F:.]{2,45}\]|[A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?\Z')
FOLDER = re.compile(r'/[A-Za-z0-9._/-]{1,200}\Z')
EMAIL = re.compile(r'[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,4}[A-Za-z]{2,63}\Z')
NAME_LIMIT = 42
RESERVED = ('/', '/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/root', '/run', '/sbin', '/sys', '/tmp', '/usr', '/var',
            '/var/www', '/var/www/html', '/home', '/opt', '/srv')
PEM_FILE = re.compile(r'/[A-Za-z0-9._/-]{1,300}\Z')
UPLOADS = 'etc/ssl/nito'
PEM_TEXT = re.compile(r'-----BEGIN [A-Z0-9 ]{1,40}-----\r?\n[A-Za-z0-9+/=\r\n:,\- ]{16,60000}-----END [A-Z0-9 ]{1,40}-----\s*\Z')
MAX_PEM = 64 * 1024
MAX_SITE_TEXT = 256 * 1024
RENEW_TIMERS = ('certbot.timer', 'certbot-renew.timer', 'snap.certbot.renew.timer')
RENEW_CRON = ('etc/cron.d/certbot', 'etc/cron.daily/certbot')
MARK = '# nito-site '
LIMITS_FILE = 'nito-limits.conf'
LIMITS = ('# Managed by Nito: one request zone and one connection zone per client address for the websites of Nito.',
          'limit_req_zone $binary_remote_addr zone=nito_requests:10m rate=20r/s;',
          'limit_conn_zone $binary_remote_addr zone=nito_connections:10m;', '')
COMPONENTS = ('nginx', 'php', 'certbot', 'postgresql')
PACKAGES = {
    'apt': {'nginx': ['nginx'],
            'php': ['php-fpm', 'php-cli', 'php-pgsql', 'php-curl', 'php-mbstring', 'php-xml', 'php-zip', 'php-gd', 'php-intl', 'php-bcmath'],
            'certbot': ['certbot', 'python3-certbot-nginx'], 'postgresql': ['postgresql']},
    'dnf': {'nginx': ['nginx'],
            'php': ['php-fpm', 'php-cli', 'php-pgsql', 'php-mbstring', 'php-xml', 'php-pecl-zip', 'php-gd', 'php-intl', 'php-bcmath'],
            'certbot': ['certbot', 'python3-certbot-nginx'], 'postgresql': ['postgresql-server']},
    'zypper': {'nginx': ['nginx'],
               'php': ['php8-fpm', 'php8-cli', 'php8-opcache', 'php8-pgsql', 'php8-curl', 'php8-mbstring', 'php8-dom', 'php8-xmlreader', 'php8-xmlwriter',
                       'php8-zip', 'php8-gd', 'php8-intl', 'php8-bcmath'],
               'certbot': ['certbot', 'python3-certbot-nginx'], 'postgresql': ['postgresql-server']},
    'pacman': {'nginx': ['nginx'], 'php': ['php-fpm', 'php-pgsql', 'php-gd', 'php-intl'],
               'certbot': ['certbot', 'certbot-nginx'], 'postgresql': ['postgresql']},
    'apk': {'nginx': ['nginx'], 'php': ['PHP-fpm', 'PHP-opcache', 'PHP-pgsql', 'PHP-curl', 'PHP-mbstring', 'PHP-xml', 'PHP-dom', 'PHP-zip', 'PHP-gd', 'PHP-intl', 'PHP-bcmath'],
            'certbot': ['certbot', 'certbot-nginx'], 'postgresql': ['postgresql']},
}
REMOVE_PACKAGES = {'apt': ['nginx', 'nginx-core', 'nginx-full', 'nginx-light', 'nginx-extras', 'nginx-common', 'certbot', 'python3-certbot-nginx',
                           'python3-certbot'],
                   'dnf': ['nginx', 'certbot', 'python3-certbot-nginx'], 'zypper': ['nginx', 'certbot', 'python3-certbot-nginx'],
                   'pacman': ['nginx', 'certbot', 'certbot-nginx'], 'apk': ['nginx', 'certbot', 'certbot-nginx']}
NGINX_PARTS = (r'nginx(-.*)?', r'libnginx-mod-.*', r'certbot(-.*)?', r'python3-certbot(-.*)?')
CERTIFICATE_USERS = ('etc/postfix/main.cf', 'etc/dovecot/dovecot.conf', 'etc/dovecot/conf.d/*.conf', 'etc/nito-mail/state.json',
                     'etc/apache2/sites-enabled/*', 'etc/httpd/conf.d/*.conf', 'etc/haproxy/haproxy.cfg')
APK_PHP = re.compile(r'^(php8[0-9])-fpm-[0-9]', re.MULTILINE)
PG_PROGRAMS = ('usr/bin/postgres', 'usr/lib/postgresql/*/bin/postgres', 'usr/pgsql-*/bin/postgres', 'usr/lib/postgresql*/bin/postgres',
               'usr/lib64/postgresql*/bin/postgres', 'usr/libexec/postgresql*/postgres', 'usr/libexec/postgresql*/bin/postgres')
PHP_PROGRAMS = ('usr/sbin/php-fpm*', 'usr/sbin/php*-fpm', 'usr/bin/php-fpm*', 'usr/bin/php*-fpm')
PHP_SOCKETS = ('run/php/php*-fpm.sock', 'run/php-fpm/www.sock', 'run/php-fpm/php-fpm.sock', 'run/php*-fpm.sock', 'var/run/php-fpm/php-fpm.sock')
PHP_UNITS = ('lib/systemd/system/php*fpm*.service', 'usr/lib/systemd/system/php*fpm*.service', 'etc/systemd/system/php*fpm*.service')
PHP_POOLS = ('etc/php/*/fpm/pool.d/*.conf', 'etc/php-fpm.d/*.conf', 'etc/php*/fpm/php-fpm.d/*.conf', 'etc/php*/php-fpm.d/*.conf', 'etc/php8/fpm/php-fpm.d/*.conf')
PHP_LISTEN = re.compile(r'^\s*listen\s*=\s*(\S+)\s*$', re.MULTILINE)
PHP_TCP = re.compile(r'(?:127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})\Z|([1-9][0-9]{0,4})\Z')
SELINUX_ROOTS = ('/var/www/', '/srv/', '/usr/share/nginx/')
CERTBOT_PLUGIN = ('usr/lib/python3*/dist-packages/certbot_nginx', 'usr/lib/python3*/site-packages/certbot_nginx',
                  'usr/lib64/python3*/site-packages/certbot_nginx', 'snap/certbot/current/lib/python3*/site-packages/certbot_nginx')
WEB_USERS = ('www-data', 'nginx', 'http', 'wwwrun')
MSMTP_DIR = 'etc/nito-msmtp'
MAIL_MODES = ('off', 'postfix', 'smtp')
SMTP_USER = re.compile(r'[!#-\[\]-~]{1,256}\Z')
SMTP_HOST = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z')

def nginx_words(text):
    words, word, quote, index, length = [], '', '', 0, len(text)
    while index < length:
        ch = text[index]
        if quote:
            if ch == '\\' and index + 1 < length:
                word += text[index + 1]
                index += 2
                continue
            if ch == quote:
                quote = ''
            else:
                word += ch
        elif ch in '"\'':
            quote = ch
        elif ch == '#':
            while index < length and text[index] != '\n':
                index += 1
            continue
        elif ch in ' \t\r\n':
            if word:
                words.append(word)
                word = ''
        elif ch in ';{}':
            if word:
                words.append(word)
                word = ''
            words.append(ch)
        else:
            word += ch
        index += 1
    if word:
        words.append(word)
    return words

def nginx_tree(text):
    words = nginx_words(text)
    position = 0

    def block():
        nonlocal position
        items = []
        current = []
        while position < len(words):
            word = words[position]
            position += 1
            if word == ';':
                if current:
                    items.append({'name': current[0], 'args': current[1:], 'children': None})
                current = []
            elif word == '{':
                items.append({'name': current[0] if current else '', 'args': current[1:], 'children': block()})
                current = []
            elif word == '}':
                return items
            else:
                current.append(word)
        if current:
            items.append({'name': current[0], 'args': current[1:], 'children': None})
        return items
    return block()

def nginx_find(items, name, inside=None):
    found = []
    for item in items or []:
        if item['name'] == name:
            found.append(item)
        if item['children'] is not None and (inside is None or item['name'] in inside):
            found.extend(nginx_find(item['children'], name, inside))
    return found

class Nginx(System):
    def nginx_tool(self):
        return self.tool('nginx')

    def nginx_version(self):
        nginx = self.nginx_tool()
        if not nginx:
            return ''
        code, output, error = self.text([nginx, '-v'])
        match = re.search(r'nginx/([0-9]+(?:\.[0-9]+){1,2})', error + output)
        return match.group(1) if match else ''

    def nginx_running(self):
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        if systemctl:
            return self.text([systemctl, 'is-active', '--quiet', 'nginx.service'])[0] == 0
        pid = self.path('run/nginx.pid')
        try:
            with open(pid, encoding='ascii', errors='replace') as handle:
                number = int(handle.read(20).strip() or 0)
            os.kill(number, 0)
            return number > 0
        except (OSError, ValueError):
            return False

    def php_program(self):
        return next((path for pattern in PHP_PROGRAMS for path in sorted(glob.glob(self.path(pattern)))), None)

    def php_socket(self):
        for pattern in PHP_SOCKETS:
            for path in sorted(glob.glob(self.path(pattern)), reverse=True):
                try:
                    if stat.S_ISSOCK(os.stat(path).st_mode):
                        return '/' + os.path.relpath(path, self.root)
                except OSError:
                    continue
        return self.php_listen()

    def php_listen(self):
        for pattern in PHP_POOLS:
            for path in sorted(glob.glob(self.path(pattern))):
                for value in PHP_LISTEN.findall(self.read_text(path, 200000)):
                    if value.startswith('/') and FOLDER.fullmatch(value):
                        return value
                    match = PHP_TCP.fullmatch(value)
                    if match and int(match.group(1) or match.group(2)) < 65536:
                        return '127.0.0.1:' + (match.group(1) or match.group(2))
        return ''

    @staticmethod
    def php_path(value):
        return value if value.startswith('/') else ''

    def php_services(self):
        return sorted(os.path.basename(path) for path in glob.glob(self.path('etc/init.d/php*fpm*')))

    def php_units(self):
        names = []
        for pattern in PHP_UNITS:
            for path in sorted(glob.glob(self.path(pattern))):
                name = os.path.basename(path)
                if '@' not in name and name not in names:
                    names.append(name)
        return names

    def certbot_tool(self):
        if self.tool('certbot'):
            return self.tool('certbot')
        snap = self.path('snap/bin/certbot')
        try:
            return self.trusted(snap) if os.path.exists(snap) else None
        except Error:
            return None

    def components(self):
        present = {'nginx': bool(self.nginx_tool()), 'php': bool(self.php_program()), 'certbot': bool(self.certbot_tool()),
                   'postgresql': any(glob.glob(self.path(pattern)) for pattern in PG_PROGRAMS)}
        return present

    def repository_components(self, groups, manager, tool):
        apt = manager == 'apt'
        pg = groups.pop('postgresql', None)
        template = 'postgresql-%d' if apt else 'postgresql%d-server'
        names = ['nginx', 'php-fpm', 'certbot', 'python3-certbot-nginx']
        if pg:
            names.extend(template % major for major in PG_MAJORS)
            if not apt:
                names.append('postgresql-server')
        if apt:
            cache = self.tool('apt-cache')
            if not cache:
                return
            code, output, _ = self.text([cache, 'policy'] + names, 8)
            pattern = r'(?m)^([a-z0-9-]+)(?::[a-z0-9-]+)?:[ \t]*\n(?:[ \t]+Installed:.*\n)?[ \t]+Candidate:[ \t]+(\S+)'
        else:
            code, output, _ = self.text([tool, '-q', '--cacheonly', 'list'] + names, 8)
            pattern = r'(?m)^([a-z0-9-]+)(?:\.\S+)?[ \t]+(\S+)'
        if code:
            return
        versions = {k:v for k,v in re.findall(pattern, output) if v != '(none)'}
        if 'nginx' in versions:
            if apt and 'php-fpm' not in versions:
                groups.pop('php', None)
            if 'certbot' not in versions or 'python3-certbot-nginx' not in versions:
                groups.pop('certbot', None)
        if not pg:
            return
        data = ('var/lib/postgresql/*/*/PG_VERSION', 'etc/postgresql/*/*/postgresql.conf') if apt else ('var/lib/pgsql/*/PG_VERSION', 'var/lib/pgsql/*/*/PG_VERSION')
        if any(glob.glob(self.path(path)) for path in data):
            return
        for major in PG_MAJORS:
            for name in ([template % major] if apt else [template % major, 'postgresql-server']):
                version = versions.get(name, '')
                if re.fullmatch(r'(?:[0-9]+:)?%d\.[0-9][A-Za-z0-9.+_~-]*' % major, version) and not re.search('alpha|beta|devel|rc[0-9]', version, re.I):
                    groups['postgresql'] = [name]
                    return

    def suse_php(self, groups, tool):
        import xml.etree.ElementTree as ET
        code, output, _ = self.text([tool, '--non-interactive', '--no-refresh', '--xmlout', 'search', '-s', '-x', 'php8-fpm', 'php8-opcache'], 8)
        if code:
            return
        try:
            packages = [item for item in ET.fromstring(output).iter('solvable') if item.get('kind') == 'package']
        except ET.ParseError:
            return
        if not any(item.get('name') == 'php8-opcache' for item in packages) and any(
                item.get('name') == 'php8-fpm' and re.match(r'8\.(?:[5-9]|[1-9][0-9]+)\.', item.get('edition', '')) for item in packages):
            groups['php'] = [name for name in groups['php'] if name != 'php8-opcache']

    def install_plan(self, present):
        try:
            manager, tool = self.package_manager()
        except Error:
            return None
        key = 'dnf' if manager in ('dnf', 'yum', 'microdnf') else manager
        table = PACKAGES.get(key)
        if not table:
            return None
        groups = {name: table[name] for name in COMPONENTS if not present.get(name)}
        if not groups:
            return None
        try:
            if manager in ('apt', 'dnf', 'yum') and any(name != 'nginx' for name in groups):
                self.repository_components(groups, manager, tool)
            elif manager == 'zypper' and 'php' in groups:
                self.suse_php(groups, tool)
            elif manager == 'apk' and 'php' in groups:
                php = self.apk_php(tool)
                groups['php'] = [name.replace('PHP', php) for name in groups['php'] if name != 'PHP-opcache' or php < 'php85']
        except (Error, OSError):
            if manager == 'apk':
                groups.pop('php', None)
        packages = [package for name in COMPONENTS for package in groups.get(name, ())]
        if not packages:
            return None
        if manager == 'apt':
            wait = ['-o', 'DPkg::Lock::Timeout=600'] if self.waits(manager, tool) else []
            command = [tool, '-y', '--no-remove'] + wait + ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'install'] + packages
        elif manager == 'zypper':
            command = [tool, '--non-interactive', 'install'] + packages
        elif manager == 'pacman':
            command = [tool, '-S', '--noconfirm', '--needed'] + packages
        elif manager == 'apk':
            command = [tool, '--wait', '3600', 'add'] + packages
        else:
            command = [tool, '-y', 'install'] + packages
        return {'manager': manager, 'packages': packages, 'command': command, 'components': list(groups)}

    def apk_php(self, tool):
        code, output, error = self.text([tool, 'search', 'php8*-fpm'], 60)
        names = sorted(set(APK_PHP.findall(output))) if code == 0 else []
        return names[-1] if names else 'php83'

    def web_user(self):
        for item in nginx_find(self.main_tree(), 'user'):
            if item['args'] and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', item['args'][0]):
                return item['args'][0]
        for name in WEB_USERS:
            try:
                pwd.getpwnam(name)
                return name
            except KeyError:
                continue
        return 'root'

    def main_tree(self):
        if not hasattr(self, '_main'):
            self._main = nginx_tree(self.read_text(self.path(NGINX_DIR + '/nginx.conf')))
        return self._main

    def read_text(self, path, limit=1 << 20):
        try:
            with open(path, 'rb') as handle:
                return handle.read(limit).decode('utf-8', 'replace')
        except OSError:
            return ''

    def includes(self):
        patterns = []
        for block in self.main_tree():
            if block['name'] != 'http' or block['children'] is None:
                continue
            for item in block['children']:
                if item['name'] != 'include' or not item['args']:
                    continue
                pattern = item['args'][0]
                if not pattern.startswith('/'):
                    pattern = '/' + NGINX_DIR + '/' + pattern
                if '*' in os.path.basename(pattern) and '*' not in os.path.dirname(pattern):
                    patterns.append(pattern)
        return patterns

    def layout(self):
        patterns = self.includes()
        others = [pattern for pattern in patterns if os.path.basename(os.path.dirname(pattern)) != 'sites-enabled' and os.path.basename(pattern) != 'mime.types']
        for pattern in patterns:
            folder = os.path.dirname(pattern)
            if os.path.basename(folder) == 'sites-enabled':
                return {'kind': 'sites', 'available': os.path.join(os.path.dirname(folder), 'sites-available'), 'enabled': folder,
                        'suffix': os.path.basename(pattern)[1:], 'others': others}
        for pattern in patterns:
            if os.path.basename(pattern) == '*.conf':
                return {'kind': 'confd', 'folder': os.path.dirname(pattern), 'suffix': '.conf', 'others': [item for item in others if item != pattern]}
        return None

    def site_files(self, layout):
        files = []
        if not layout:
            return files
        if layout['kind'] == 'sites':
            available = {os.path.realpath(path): path for path in sorted(glob.glob(self.path(layout['available'] + '/*'))) if os.path.isfile(path)}
            active, extra = set(), []
            for path in sorted(glob.glob(self.path(layout['enabled'] + '/*'))):
                if not os.path.isfile(path):
                    continue
                real = os.path.realpath(path)
                if os.path.islink(path) and real in available:
                    active.add(real)
                else:
                    extra.append((real if os.path.islink(path) else path, True))
            files = [(path, real in active) for real, path in sorted(available.items(), key=lambda item: item[1])] + extra
            patterns = layout['others']
        else:
            patterns = [layout['folder'] + '/*' + layout['suffix']] + layout['others']
        for pattern in patterns:
            for path in sorted(glob.glob(self.path(pattern))):
                if os.path.isfile(path) and not os.path.islink(path) and (path, True) not in files:
                    files.append((path, True))
            for path in sorted(glob.glob(self.path(pattern + '.off'))):
                if os.path.isfile(path):
                    files.append((path, False))
        return files

    @staticmethod
    def own_settings(text):
        if not text.startswith(MARK):
            return None
        try:
            settings = json.loads(text.split('\n', 1)[0][len(MARK):])
        except ValueError:
            return None
        if not isinstance(settings, dict) or settings.get('kind') not in ('site', 'proxy'):
            return None
        name, aliases, root = settings.get('name'), settings.get('aliases') or [], settings.get('root')
        php, upstream, certificate = settings.get('php') or '', settings.get('upstream') or '', settings.get('certificate') or ''
        if not isinstance(name, str) or not DOMAIN.fullmatch(name) or not isinstance(root, str) or not FOLDER.fullmatch(root):
            return None
        if not isinstance(aliases, list) or any(not isinstance(alias, str) or not DOMAIN.fullmatch(alias) for alias in aliases):
            return None
        if not isinstance(php, str) or (php and not FOLDER.fullmatch(php) and not re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', php)):
            return None
        if not isinstance(upstream, str) or (upstream and not UPSTREAM.fullmatch(upstream)):
            return None
        if not isinstance(certificate, str) or (certificate and not re.fullmatch(r'[A-Za-z0-9._-]{1,253}', certificate)):
            return None
        own, key = settings.get('ownCertificate') or '', settings.get('ownKey') or ''
        if not isinstance(own, str) or not isinstance(key, str) or (own and not PEM_FILE.fullmatch(own)) or (key and not PEM_FILE.fullmatch(key)):
            return None
        if type(settings.get('allowHttp', False)) is not bool:
            return None
        result = {'name': name, 'aliases': aliases, 'kind': settings['kind'], 'root': root, 'php': php, 'upstream': upstream,
                  'allowHttp': settings.get('allowHttp', False),
                  'websocket': bool(settings.get('websocket')), 'tls': bool(settings.get('tls')), 'certificate': certificate,
                  'ownCertificate': own, 'ownKey': key}
        mail = Nginx.stored_mail(settings.get('mail'))
        if mail:
            result['mail'] = mail
        return result

    @staticmethod
    def stored_mail(mail):
        if not isinstance(mail, dict) or mail.get('mode') not in MAIL_MODES:
            return None
        if mail['mode'] == 'off':
            return {'mode': 'off'}
        sender = mail.get('sender')
        if not isinstance(sender, str) or not EMAIL.fullmatch(sender):
            return None
        if mail['mode'] == 'postfix':
            return {'mode': 'postfix', 'sender': sender}
        host, port, security, user = mail.get('host'), mail.get('port'), mail.get('security'), mail.get('user', '')
        if not Nginx.smtp_host(host) or type(port) is not int or not 0 < port < 65536 or security not in ('starttls', 'tls') \
                or not isinstance(user, str) or (user and not SMTP_USER.fullmatch(user)):
            return None
        return {'mode': 'smtp', 'sender': sender, 'host': host, 'port': port, 'security': security, 'user': user}

    @staticmethod
    def smtp_host(host):
        if not isinstance(host, str) or not host or len(host) > 253 or '%' in host:
            return False
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return bool(SMTP_HOST.fullmatch(host))

    def site_entry(self, path, enabled, certificates):
        text = self.read_text(path, 256 * 1024)
        settings = self.own_settings(text)
        tree = nginx_tree(text)
        servers = nginx_find(tree, 'server')
        names, ports, roots, upstreams, php, tls, certificate = [], [], [], [], False, False, ''
        for server in servers:
            listened = False
            for item in server['children'] or []:
                if item['name'] == 'server_name':
                    for name in item['args']:
                        if name not in names and name != '_':
                            names.append(name)
                elif item['name'] == 'listen':
                    listened = True
                    spec = item['args'][0] if item['args'] else '80'
                    port = re.search(r'(?:^|:)([0-9]{1,5})\Z', spec.split('[')[-1].split(']')[-1] if spec.startswith('[') else spec)
                    number = port.group(1) if port else ('80' if not spec.startswith('unix:') else '')
                    if 'ssl' in item['args'][1:]:
                        tls = True
                    if number and number not in ports:
                        ports.append(number)
                elif item['name'] == 'root' and item['args'] and item['args'][0] not in roots:
                    roots.append(item['args'][0])
                elif item['name'] == 'ssl_certificate' and item['args']:
                    tls = True
                    match = re.search(r'/live/([A-Za-z0-9._-]{1,253})/', item['args'][0])
                    certificate = certificate or (match.group(1) if match else '')
            if not listened and '80' not in ports:
                ports.append('80')
            for item in nginx_find(server['children'], 'proxy_pass'):
                if item['args'] and item['args'][0] not in upstreams:
                    upstreams.append(item['args'][0])
            if nginx_find(server['children'], 'fastcgi_pass'):
                php = True
        kind = 'proxy' if upstreams and not php else 'php' if php else 'static' if roots else 'other'
        base = os.path.basename(path)
        for suffix in ('.conf.off', '.conf'):
            if base.endswith(suffix):
                base = base[:-len(suffix)]
                break
        entry = {'file': '/' + os.path.relpath(path, self.root), 'id': base, 'name': names[0] if names else base, 'names': names,
                 'ports': ports, 'root': roots[0] if roots else '', 'upstream': upstreams[0] if upstreams else '', 'kind': kind,
                 'enabled': enabled, 'tls': tls, 'certificate': certificate, 'managed': settings is not None, 'servers': len(servers)}
        entry['digest'] = hashlib.sha256(text.encode('utf-8', 'surrogateescape')).hexdigest()
        if settings:
            entry['settings'] = settings
            head, _, rest = text.partition('\n')
            try:
                sha = json.loads(head[len(MARK):]).get('sha')
            except (ValueError, AttributeError):
                sha = None
            entry['edited'] = not isinstance(sha, str) or sha != hashlib.sha256(rest.encode('utf-8', 'surrogateescape')).hexdigest()
            if self.php_path(settings['php']) and not os.path.exists(self.path(settings['php'].lstrip('/'))):
                entry['phpMissing'] = True
        if settings and settings['ownCertificate'] and settings['tls']:
            entry['ownCertificate'] = settings['ownCertificate']
            entry['certificate'] = ''
            dates = self.certificate_dates(self.path(settings['ownCertificate'].lstrip('/')))
            entry['expires'], entry['expired'] = dates['expires'], dates['expired']
            entry['expiresAt'] = dates.get('expiresAt')
            return entry
        found = certificates.get(certificate) if certificate else None
        if not found:
            found = next((item for item in certificates.values() if names and set(names) <= set(item['domains'])), None)
        if found:
            entry['certificate'] = found['name']
            entry['expires'] = found['expires']
            entry['expiresAt'] = found.get('expiresAt')
            entry['expired'] = found['expired']
        return entry

    def certificate_dates(self, path):
        item = {'domains': [], 'expires': '', 'expired': False}
        openssl = self.tool('openssl')
        if not openssl or not os.path.isfile(path):
            return item
        code, output, _ = self.text([openssl, 'x509', '-in', path, '-noout', '-enddate', '-ext', 'subjectAltName'])
        if code != 0:
            return item
        match = re.search(r'notAfter=([A-Za-z]{3}) +([0-9]{1,2}) ([0-9:]{8}) ([0-9]{4})', output)
        if match:
            try:
                when = time.strptime(' '.join(match.groups()), '%b %d %H:%M:%S %Y')
                item['expires'] = time.strftime('%Y-%m-%d', when)
                item['expiresAt'] = calendar.timegm(when)
                item['expired'] = item['expiresAt'] < time.time()
            except (ValueError, OverflowError):
                pass
        item['domains'] = sorted(set(re.findall(r'DNS:([A-Za-z0-9.*-]{1,253})', output)))
        return item

    def certificates(self):
        found = {}
        for folder in sorted(glob.glob(self.path(LETSENCRYPT + '/live/*/'))):
            name = os.path.basename(folder.rstrip('/'))
            certificate = os.path.join(folder, 'cert.pem')
            if not os.path.isfile(certificate) or not re.fullmatch(r'[A-Za-z0-9._-]{1,253}', name):
                continue
            found[name] = dict(self.certificate_dates(certificate), name=name)
        return found

    def renewal_timer(self):
        for name in RENEW_TIMERS:
            for folder in ('lib/systemd/system/', 'usr/lib/systemd/system/', 'etc/systemd/system/'):
                if os.path.isfile(self.path(folder + name)):
                    return name
        return ''

    def renewal_active(self):
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        timer = self.renewal_timer()
        if systemctl and timer:
            return self.text([systemctl, 'is-enabled', '--quiet', '--', timer])[0] == 0 and self.text([systemctl, 'is-active', '--quiet', '--', timer])[0] == 0
        return any(os.path.isfile(self.path(cron)) for cron in RENEW_CRON) and (not systemctl or bool(self.tool('cron') or self.tool('crond')))

    def enable_renewal(self):
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        timer = self.renewal_timer()
        if systemctl and timer:
            self.changed([systemctl, 'enable', '--now', '--', timer], 60)
            return True
        return any(os.path.isfile(self.path(cron)) for cron in RENEW_CRON)

    def inventory(self):
        present = self.components()
        layout = self.layout() if present['nginx'] else None
        certificates = self.certificates()
        sites = [entry for entry in (self.site_entry(path, enabled, certificates) for path, enabled in self.site_files(layout)) if entry['servers']]
        if present['nginx']:
            own = self.site_entry(self.path(NGINX_DIR + '/nginx.conf'), True, certificates)
            if own['servers']:
                own.update(id='nginx.conf', system=True, managed=False)
                sites.insert(0, own)
        return present, layout, certificates, sites

    @staticmethod
    def valid_ports(pair):
        return (len(pair) == 2 and all(type(port) is int and 1 <= port <= 65535 for port in pair)
                and pair[0] != pair[1])

    def web_ports(self):
        path = self.path(WEB_PORTS)
        if not os.path.lexists(path):
            return 80, 443
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022
                or info.st_nlink != 1 or info.st_size > 64):
            fail(PORT_UNSAFE, 'blocked')
        try:
            pair = json.loads(self.read_text(path, 64))
        except ValueError:
            fail(PORT_UNSAFE, 'blocked')
        if not isinstance(pair, list) or not self.valid_ports(pair):
            fail(PORT_UNSAFE, 'blocked')
        return tuple(pair)

    def certificate_lock(self, sites, certificates):
        if certificates or any(site['tls'] or site['certificate'] or site.get('ownCertificate')
                               or site.get('settings', {}).get('tls') for site in sites):
            return True
        for pattern in (LETSENCRYPT + '/live/*/', LETSENCRYPT + '/archive/*/', LETSENCRYPT + '/renewal/*.conf',
                        UPLOADS + '/*/certificate.pem'):
            if glob.glob(self.path(pattern)):
                return True
        try:
            code, config, _ = self.text([self.need('nginx'), '-T'], 20)
            return bool(code or nginx_find(nginx_tree(config), 'ssl_certificate'))
        except (Error, OSError, RecursionError):
            return True

    def nginx_state(self, request=None):
        present, layout, certificates, sites = self.inventory()
        job = self.job(request)
        task = self.read_text(os.path.join(self.job_folder() or '', 'task'), 200).strip() if self.job_folder() else ''
        plan = None if job and job['running'] else self.install_plan(present)
        problem = ''
        if present['nginx']:
            code, output, error = self.nginx_test()
            if code != 0:
                problem = printable(error or output, 1500)
        state = {'ok': True, 'nginx': present['nginx'], 'version': self.nginx_version(), 'running': self.nginx_running() if present['nginx'] else False, 'problem': problem,
                 'php': present['php'], 'phpSocket': self.php_socket() if present['php'] else '', 'certbot': present['certbot'],
                 'renewal': self.renewal_active() if present['certbot'] else False,
                 'certbotNginx': any(glob.glob(self.path(pattern)) for pattern in CERTBOT_PLUGIN), 'postgresql': present['postgresql'],
                 'postfix': self.postfix_present(), 'msmtp': self.msmtp_present(),
                 'layout': layout['kind'] if layout else '', 'user': self.web_user() if present['nginx'] else '',
                 'installable': plan['packages'] if plan else [], 'manager': plan['manager'] if plan else '',
                 'unavailable': [name for name in COMPONENTS if not present[name] and (not plan or name not in plan['components'])],
                 'sites': sites, 'certificates': sorted(certificates.values(), key=lambda item: item['name']),
                 'job': dict(job, task=task) if job else None}
        state['httpPort'], state['httpsPort'] = self.web_ports()
        state['portsLocked'] = bool(present['nginx'] and (problem or (job and job['running']) or self.certificate_lock(sites, certificates)))
        return self.sealed(state, 'nginx', present, layout, state['httpPort'], state['httpsPort'], state['portsLocked'],
                           [(site['file'], site['enabled'], site['names'], site['tls'], site['digest']) for site in sites],
                           sorted(certificates), state['manager'], state['installable'], state['unavailable'], state['renewal'])

    def handle_nginx(self, request):
        if request['op'] == 'apply' and os.path.isdir(self.path(NGINX_DIR)):
            lock = os.open(self.path(NGINX_DIR), os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
            try:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    fail('A task is still running on this server. Wait until it is done.', 'refused')
                return self.nginx_request(request)
            finally:
                os.close(lock)
        return self.nginx_request(request)

    def nginx_request(self, request):
        before = self.nginx_state(request)
        if request['op'] == 'inspect':
            if 'source' in request:
                before['source'] = self.site_text(self.site_of({'file': request.get('source')}, before))
            return before
        action = request.get('action')
        if not isinstance(action, dict) or not isinstance(action.get('kind'), str):
            fail('The server management request is invalid.')
        if request.get('snapshot') != before['snapshot']:
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
        if before['job'] and before['job']['running']:
            fail('A task is still running on this server. Wait until it is done.', 'refused')
        kind = action['kind']
        ports = ()
        if kind == 'install':
            self.install(before)
        elif kind == 'ports':
            kept = self.change_ports(action, before)
            return dict(self.nginx_state(request), keptPorts=sorted(kept))
        elif kind in ('create', 'proxy'):
            ports = self.create(action, before)
        elif kind == 'edit':
            ports = self.edit(self.site_of(action, before), action, before)
        elif kind == 'text':
            self.edit_text(self.site_of(action, before), action, before['portsLocked'])
        elif kind == 'renewal':
            if not before['certbot'] or not self.enable_renewal():
                fail('Automatic renewal needs the Certbot timer or cron job, which this server does not have.', 'blocked')
        elif kind in ('enable', 'disable'):
            site = self.site_of(action, before)
            if kind == 'enable' and not site['enabled'] and site['kind'] == 'proxy':
                self.check_proxy(site['upstream'], site['names'], site['tls'], before, site['file'])
            self.switch(site, kind == 'enable')
        elif kind == 'remove':
            self.remove(self.site_of(action, before), action, before)
        elif kind == 'certificate':
            self.certificate(self.site_of(action, before), action, before)
        elif kind == 'attachCertificate':
            ports = self.attach_certificate(self.site_of(action, before), action, before)
        elif kind == 'testmail':
            self.test_mail(self.site_of(action, before), action)
        elif kind == 'removeCertificate':
            self.remove_certificate(self.site_of(action, before), before)
        elif kind == 'uninstall':
            self.uninstall(action, before)
        else:
            fail('The server management request is invalid.')
        if ports:
            try:
                self.open_ports(ports)
            except (Error, OSError):
                return dict(self.nginx_state(request), firewallWarning=True)
        return self.nginx_state(request)

    def site_of(self, action, before):
        site = next((item for item in before['sites'] if item['file'] == action.get('file')), None)
        if not site or site.get('system'):
            fail('The server management request is invalid.')
        return site

    def site_text(self, site):
        path = self.path(site['file'])
        if os.path.getsize(path) > MAX_SITE_TEXT:
            fail('The nginx file of this website is too large to edit here.', 'blocked')
        with open(path, 'rb') as handle:
            data = handle.read(MAX_SITE_TEXT + 1)
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            fail('The nginx file of this website is not UTF-8 text.', 'blocked')
        return {'file': site['file'], 'text': text, 'digest': hashlib.sha256(data).hexdigest()}

    def edit_text(self, site, action, locked=False):
        text, digest = action.get('text'), action.get('digest')
        if not isinstance(text, str) or not isinstance(digest, str) or len(text.encode('utf-8')) > MAX_SITE_TEXT \
                or any(ord(ch) < 32 and ch not in '\t\n\r' for ch in text) or '\x7f' in text:
            fail('The nginx file of this website is too large to edit here.' if isinstance(text, str) and len(text.encode('utf-8')) > MAX_SITE_TEXT
                 else 'The server management request is invalid.', 'invalid')
        path = self.path(site['file'])
        with open(path, 'rb') as handle:
            previous = handle.read(MAX_SITE_TEXT + 1)
        if hashlib.sha256(previous).hexdigest() != digest:
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
        if locked:
            def listeners(data):
                return [item['args'] for item in nginx_find(nginx_tree(data), 'listen')]
            if listeners(text) != listeners(previous.decode('utf-8')):
                fail(PORT_LOCK, 'blocked')
        self.guard_proxy_text(text)
        info = os.stat(path)

        def put(data):
            folder = os.path.dirname(path)
            with tempfile.NamedTemporaryFile('wb', dir=folder, delete=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
                temporary = handle.name
            os.chmod(temporary, stat.S_IMODE(info.st_mode))
            os.chown(temporary, info.st_uid, info.st_gid)
            os.replace(temporary, path)
        put(text.encode('utf-8'))
        self.reload(lambda: put(previous))

    def store_upload(self, action, name):
        texts = (action.get('uploadCertificate'), action.get('uploadKey'))
        if any(not isinstance(text, str) or len(text) > MAX_PEM or not PEM_TEXT.search(text.strip() + '\n') for text in texts):
            fail('Choose a PEM certificate and a PEM key file.', 'invalid')
        if not re.fullmatch(r'(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+', texts[0].strip()) \
                or 'PRIVATE KEY' not in texts[1].split('\n', 1)[0] or 'ENCRYPTED' in texts[1].split('\n', 1)[0]:
            fail('Choose a PEM certificate and a PEM key file.', 'invalid')
        base = self.path(UPLOADS)
        folder = os.path.join(base, name)
        for item in (os.path.dirname(base), base, folder):
            if os.path.islink(item):
                fail('The server operation could not be completed safely.', 'uncertain')
        created = not os.path.isdir(folder)
        os.makedirs(folder, mode=0o755, exist_ok=True)
        os.chmod(base, 0o755)
        os.chmod(folder, 0o755)
        paths = (os.path.join(folder, 'certificate.pem'), os.path.join(folder, 'key.pem'))
        for path in paths:
            if os.path.lexists(path) and (os.path.islink(path) or not os.path.isfile(path)):
                fail('The server operation could not be completed safely.', 'uncertain')

        def replace(path, data, mode):
            descriptor, temporary = tempfile.mkstemp(dir=folder)
            try:
                with os.fdopen(descriptor, 'wb') as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temporary, mode)
                os.chown(temporary, 0, 0)
                os.replace(temporary, path)
            finally:
                if os.path.lexists(temporary):
                    os.unlink(temporary)

        def cleanup():
            if created and os.path.isdir(folder) and not os.listdir(folder):
                os.rmdir(folder)

        relative = tuple('/' + os.path.relpath(path, self.root) for path in paths)
        with ExitStack() as rollback:
            rollback.callback(cleanup)
            for path, text, mode in zip(paths, texts, (0o644, 0o600)):
                old = None
                if os.path.isfile(path):
                    with open(path, 'rb') as handle:
                        old = handle.read()
                replace(path, text.strip().replace('\r\n', '\n').encode('ascii', 'replace') + b'\n', mode)
                if old is None:
                    rollback.callback(os.unlink, path)
                else:
                    rollback.callback(replace, path, old, mode)
            self.valid_own({'ownCertificate': relative[0], 'ownKey': relative[1]})
            return relative, rollback.pop_all().close

    def drop_upload(self, certificate):
        prefix = '/' + UPLOADS + '/'
        if not isinstance(certificate, str) or not certificate.startswith(prefix):
            return
        folder = self.path(os.path.dirname(certificate).lstrip('/'))
        if os.path.dirname(folder) == self.path(UPLOADS) and os.path.isdir(folder) and not os.path.islink(folder):
            shutil.rmtree(folder, ignore_errors=True)

    def runner(self, method, argument):
        packed = base64.b64encode(zlib.compress(source_code().encode())).decode('ascii')
        code = ("import base64,zlib,sys;s=zlib.decompress(base64.b64decode('" + packed + "')).decode();"
                "g={'__name__':'nito_nginx_job','__nito_source__':s};exec(compile(s,'<nito>','exec'),g);"
                "sys.exit(g['Nginx']({})." + method + "(sys.argv[1]))")
        return [self.trusted(sys.executable), '-I', '-c', code, argument]

    def begin_task(self, name, manager, command):
        folder = self.job_folder(True)
        task = os.path.join(folder, 'task')
        if os.path.exists(task):
            os.unlink(task)
        self.package_job(manager, 'package', command)
        with open(task, 'w', encoding='utf-8') as handle:
            handle.write(name + '\n')

    def install(self, before):
        plan = self.install_plan(self.components())
        if not plan or plan['manager'] != before['manager'] or plan['packages'] != before['installable']:
            fail('The server management request is invalid.')
        holder, busy = self.holder(plan['manager']), self.manager_busy(plan['manager'])
        if busy and not holder and not self.waits(plan['manager'], plan['command'][0]):
            fail('The package manager is busy on this server. Try again later.', 'refused', busy)
        self.begin_task('install', plan['manager'], self.runner('install_job', json.dumps(plan['command'])))

    def install_job(self, argument):
        command = json.loads(argument)
        sys.stdout.flush()
        if os.path.basename(command[0]) == 'apt-get':
            if subprocess.call([command[0], '-o', 'APT::Update::Error-Mode=any', 'update'], stdin=subprocess.DEVNULL):
                return 1
        if subprocess.call(command, stdin=subprocess.DEVNULL) != 0:
            return 1
        self.tools = {}
        self.enable_services()
        return self.finish_job(self.web_ports())

    def finish_job(self, ports):
        try:
            self.open_ports(ports)
        except (Error, OSError) as error:
            print(WEB_RULE_ERROR, getattr(error, 'detail', '') or error, flush=True)
            return 20
        print('Done')
        sys.stdout.flush()
        return 0

    def enable_services(self):
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        units = ['nginx.service'] + (self.php_units() if systemctl else self.php_services())
        if self.renewal_timer():
            units.append(self.renewal_timer())
        for unit in units:
            if systemctl:
                self.text([systemctl, 'enable', '--now', '--', unit], 60)
            elif self.tool('rc-update') and self.tool('rc-service'):
                self.text([self.tool('rc-update'), 'add', unit.replace('.service', ''), 'default'])
                self.text([self.tool('rc-service'), unit.replace('.service', ''), 'start'], 60)

    @staticmethod
    def covers_port(target, port):
        names, _, protocol = target.partition('/')
        if protocol and protocol != 'tcp':
            return False
        if names == 'Anywhere':
            return True
        if names in ('Nginx Full', 'WWW Full'):
            return port in (80, 443)
        if names in ('Nginx HTTP', 'WWW', 'http'):
            return port == 80
        if names in ('Nginx HTTPS', 'WWW Secure', 'https'):
            return port == 443
        return any(span and span[0] <= port <= span[1] for span in map(port_range, names.split(',')))

    def ufw_missing(self, tool, ports):
        allowed = {False: set(), True: set()}
        for line in self.working([tool, 'status'], timeout=30)[1].splitlines():
            rule = re.fullmatch(r'(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?: IN)?\s+Anywhere(?: \(v6\))?(?:\s+#.*)?', line.strip())
            if not rule:
                continue
            target, action = rule.groups()
            ipv6 = target.endswith(' (v6)')
            if ipv6:
                target = target[:-5].strip()
            for port in ports:
                if port not in allowed[ipv6] and self.covers_port(target, port):
                    if action in ('DENY', 'REJECT'):
                        fail(WEB_RULE_ERROR, 'refused', line)
                    allowed[ipv6].add(port)
        missing = {}
        if self.firewall_policy('ufw', True, [])['in'] != 'allow':
            dual = self.ipv6() and not re.search(r"""(?im)^\s*IPV6\s*=\s*["']?no\b""", self.read_text(self.path('etc/default/ufw'), 65536))
            for port in ports:
                if port not in allowed[False]:
                    missing[port] = '0.0.0.0/0' if port in allowed[True] else ''
                elif dual and port not in allowed[True]:
                    missing[port] = '::/0'
        return missing

    @staticmethod
    def ufw_port(port, source):
        return ['from', source, 'to', 'any', 'port', str(port), 'proto', 'tcp'] if source else [str(port) + '/tcp']

    def open_ports(self, ports, old=(), undo=None):
        if undo is None and not (self.tool('ufw') or self.tool('firewall-cmd')):
            return set()
        kind, active = self.firewall_kind()
        if not active:
            return set()
        kept = set()
        def apply(change, reverse):
            output = self.changed(change, 30)
            if undo is not None and not any(word in (output or '') for word in ('Skipping', 'ALREADY_ENABLED', 'NOT_ENABLED')):
                undo.append(reverse)

        if kind == 'ufw':
            tool = self.tool('ufw')
            other = self.tool('firewall-cmd') if undo is not None else None
            if other and self.text([other, '--state'])[0] == 0:
                fail(WEB_RULE_ERROR, 'refused')
            missing = self.ufw_missing(tool, ports)
            for port, source in missing.items():
                rule = self.ufw_port(port, source)
                apply([tool, 'allow'] + rule, [tool, '--force', 'delete', 'allow'] + rule)
            if missing and self.ufw_missing(tool, ports):
                fail(WEB_RULE_ERROR, 'refused')
            if old:
                status = self.working([tool, 'status'], timeout=20)[1]
                for port in old:
                    flags = re.findall(r'(?m)^%d/tcp( \(v6\))?[ \t]+ALLOW(?: IN)?[ \t]+Anywhere(?: \(v6\))?[ \t]*$' % port, status)
                    if not flags:
                        continue
                    if len(set(flags)) != len(flags):
                        kept.add(port)
                        continue
                    source = '' if set(flags) == {'', ' (v6)'} else ('::/0' if flags[0] else '0.0.0.0/0')
                    rule = self.ufw_port(port, source)
                    apply([tool, '--force', 'delete', 'allow'] + rule, [tool, 'allow'] + rule)
                status = self.working([tool, 'status'], timeout=20)[1]
                for port in old:
                    if port not in kept and re.search(r'(?m)^%d/tcp(?: \(v6\))?[ \t]+ALLOW(?: IN)?[ \t]+Anywhere(?: \(v6\))?[ \t]*$' % port, status):
                        fail(WEB_RULE_ERROR, 'refused')
                for target in re.findall(r'(?m)^(.+?)[ \t]+(?:ALLOW|LIMIT)(?: IN)?[ \t]+Anywhere', status):
                    kept.update(port for port in old if self.covers_port(target.replace(' (v6)', ''), port))
        elif kind == 'firewalld':
            tool = self.tool('firewall-cmd')
            changes, removals = [], []
            scope = []
            if undo is not None:
                listing = self.working([tool, '--get-active-zones'])[1]
                zones = [line.split()[0] for line in listing.splitlines() if line and not line[0].isspace()]
                if len(zones) > 1 or (zones and not ZONE_NAME.fullmatch(zones[0])):
                    fail(WEB_RULE_ERROR, 'refused')
                if zones:
                    scope = ['--zone=' + zones[0]]
            commands = ([tool] + scope, [tool, '--permanent'] + scope)
            for args in commands:
                zone = self.working(args + ['--list-all'], timeout=30)[1]
                fields = dict(re.findall(r'(?m)^[ \t]*(target|services|ports):[ \t]*(.*)$', zone))
                if 'ports' not in fields or 'services' not in fields:
                    fail(WEB_RULE_ERROR, 'refused')
                blocked = re.findall(r'(?m)^\s*rule (?:family="ipv[46]" )?(?:port port="([0-9-]+)" protocol="tcp"|service name="(\w+)") (?:reject|drop)\b', zone)
                if any(self.covers_port(span or name, port) for span, name in blocked for port in ports):
                    fail(WEB_RULE_ERROR, 'refused')
                services = fields['services'].split()
                entries = fields['ports'].split()
                for port in ports:
                    if fields.get('target') != 'ACCEPT' and not any(self.covers_port(item, port) for item in services + entries):
                        changes.append((args, port))
                for port in old:
                    token = '%d/tcp' % port
                    if token in entries:
                        removals.append((args, port))
                    if any(self.covers_port(item, port) for item in services + entries if item != token):
                        kept.add(port)
            for args, port in changes:
                apply(args + ['--add-port=%d/tcp' % port], args + ['--remove-port=%d/tcp' % port])
            for args, port in removals:
                apply(args + ['--remove-port=%d/tcp' % port], args + ['--add-port=%d/tcp' % port])
            if undo is not None:
                for args in commands:
                    active = self.working(args + ['--list-ports'], timeout=20)[1].split()
                    if any('%d/tcp' % port not in active for scope, port in changes if scope == args) or any(
                            '%d/tcp' % port in active for scope, port in removals if scope == args):
                        fail(WEB_RULE_ERROR, 'refused')
        elif undo is not None:
            fail(WEB_RULE_ERROR, 'refused', kind)
        return kept

    def tcp_ports(self):
        found = set()
        for name in ('proc/net/tcp', 'proc/net/tcp6'):
            try:
                with open(self.path(name), encoding='ascii') as handle:
                    if 'local_address' not in handle.readline():
                        fail(PORT_UNSAFE, 'blocked')
                    for line in handle:
                        fields = line.split()
                        if fields[3] == '0A':
                            found.add(int(fields[1].rsplit(':', 1)[1], 16))
            except FileNotFoundError:
                if name.endswith('6') and not self.ipv6():
                    continue
                fail(PORT_UNSAFE, 'blocked')
        return found

    def port_file(self, path, limit):
        folder = os.path.dirname(path)
        if os.path.realpath(path) != path or not path.startswith(self.path(NGINX_DIR) + '/'):
            fail(PORT_UNSAFE, 'blocked')
        for directory in (self.path(NGINX_DIR), folder):
            info = os.lstat(directory)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022:
                fail(PORT_UNSAFE, 'blocked')
        if not os.path.lexists(path):
            return None
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit
                or info.st_uid != self.owner or info.st_mode & 0o022):
            fail(PORT_UNSAFE, 'blocked')
        with open(path, encoding='utf-8', newline='') as stream:
            return stream.read(limit + 1)

    def change_ports(self, action, before):
        if not before['nginx'] or not before['layout'] or before['problem']:
            fail(PORT_UNSAFE, 'blocked')
        if before['portsLocked']:
            fail(PORT_LOCK, 'blocked')
        new = action.get('httpPort'), action.get('httpsPort')
        old = before['httpPort'], before['httpsPort']
        if (set(action) != {'kind', 'httpPort', 'httpsPort'} or not self.valid_ports(new)
                or new == old or {22, self.port}.intersection(new + old)):
            fail(PORT_BUSY, 'invalid')
        busy = self.tcp_ports()
        if any(port in busy and port != previous for port, previous in zip(new, old)):
            fail(PORT_BUSY, 'blocked')
        changes, shared = [], set()
        live = False
        for site in before['sites']:
            if site['kind'] == 'proxy':
                self.guard_proxy(site['upstream'], site['names'], set(new))
            if not site['managed'] or site.get('system'):
                if site['enabled']:
                    shared.update(int(p) for p in site['ports'])
                continue
            if site.get('edited') or site['ports'] != [str(old[0])]:
                fail(PORT_UNSAFE, 'blocked', site['file'])
            if old[0] == new[0]:
                continue
            path = self.path(site['file'])
            text = self.port_file(path, MAX_SITE_TEXT)
            if not text or hashlib.sha256(text.encode()).hexdigest() != site['digest']:
                fail(PORT_UNSAFE, 'changed')
            head, _, body = text.partition('\n')
            settings = json.loads(head[len(MARK):])
            body, count = re.subn(r'(?m)^(    listen (?:\[::\]:)?)%d;$' % old[0],
                                  lambda match: match[1] + str(new[0]) + ';', body)
            if not count or count != len(nginx_find(nginx_tree(body), 'listen')):
                fail(PORT_UNSAFE, 'blocked', site['file'])
            settings['sha'] = hashlib.sha256(body.encode()).hexdigest()
            changes.append((path, text, MARK + json.dumps(settings, separators=(',', ':'), sort_keys=True) + '\n' + body))
            live = live or site['enabled']
        if shared.intersection(set(new) - set(old)):
            fail(PORT_BUSY, 'blocked')
        config = self.path(WEB_PORTS)
        changes.append((config, self.port_file(config, 64), json.dumps(new) + '\n'))
        if self.web_ports() != old or self.certificate_lock(before['sites'], before['certificates']):
            fail(PORT_UNSAFE, 'changed')
        undo, files = [], []
        reloaded = False
        try:
            for path, previous, content in changes:
                if self.port_file(path, MAX_SITE_TEXT) != previous:
                    fail(PORT_UNSAFE, 'changed')
                self.write_site(path, content, True)
                files.append((path, previous, content))
            if live and before['running']:
                reloaded = True
                self.reload()
                for _ in range(25):
                    busy = self.tcp_ports()
                    if new[0] in busy and (old[0] not in busy or old[0] in shared):
                        break
                    time.sleep(0.1)
                if new[0] not in busy:
                    fail(PORT_BUSY, 'refused')
            else:
                code, output, error = self.nginx_test()
                if code:
                    fail('nginx did not accept the configuration.', 'refused', printable(error or output, 1500))
            if self.certificate_lock(before['sites'], before['certificates']):
                fail(PORT_LOCK, 'blocked')
            previous = set(old) - set(new)
            kept = previous.intersection(shared | self.tcp_ports())
            kept.update(self.open_ports(tuple(port for port in new if port not in old), sorted(previous - kept), undo))
            _, _, certificates, sites = self.inventory()
            if self.certificate_lock(sites, certificates):
                fail(PORT_LOCK, 'blocked')
            return kept
        except (Error, OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            failed = False
            for command in reversed(undo):
                try:
                    self.changed(command, 15)
                except (Error, OSError, subprocess.TimeoutExpired):
                    failed = True
            for path, previous, content in reversed(files):
                try:
                    if self.port_file(path, MAX_SITE_TEXT) != content:
                        failed = True
                        continue
                    if previous is None:
                        os.unlink(path)
                    else:
                        self.write_site(path, previous, True)
                except (Error, OSError, ValueError):
                    failed = True
            if reloaded:
                self.reload()
            if failed:
                fail(PORT_UNSAFE, 'refused', 'Check nginx and the firewall.')
            raise

    def site_path(self, layout, base, enabled=True):
        if layout['kind'] == 'sites':
            return os.path.join(self.path(layout['available']), base + layout['suffix'] if layout['suffix'] else base + '.conf')
        return os.path.join(self.path(layout['folder']), base + layout['suffix'] + ('' if enabled else '.off'))

    def limits_path(self):
        layout = self.layout()
        patterns = (layout['others'] + ([os.path.join(layout['folder'], '*' + layout['suffix'])] if layout['kind'] == 'confd' else [])) if layout else []
        for pattern in patterns:
            folder = self.path(os.path.dirname(pattern).lstrip('/'))
            if os.path.basename(pattern) == '*.conf' and os.path.isdir(folder):
                return os.path.join(folder, LIMITS_FILE)
        return None

    def ensure_limits(self):
        path = self.limits_path()
        if not path:
            return False
        text = '\n'.join(LIMITS)
        if self.read_text(path, 4000) != text:
            self.new_limits = not os.path.exists(path)
            self.write_site(path, text)
        return True

    def drop_limits(self):
        path = self.limits_path()
        if getattr(self, 'new_limits', False) and path and os.path.isfile(path):
            os.unlink(path)
        self.new_limits = False

    def write_site(self, path, text, preserve=False):
        folder = os.path.dirname(path)
        info = os.lstat(path) if preserve and os.path.exists(path) else None
        temporary = None
        try:
            with tempfile.NamedTemporaryFile('w', dir=folder, delete=False, encoding='utf-8') as handle:
                temporary = handle.name
                handle.write(text)
                handle.flush()
                if info and os.fstat(handle.fileno()).st_gid != info.st_gid:
                    os.fchown(handle.fileno(), -1, info.st_gid)
                os.fchmod(handle.fileno(), info.st_mode & 0o777 if info else 0o644)
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def nginx_test(self):
        return self.text([self.need('nginx'), '-t'], 30)

    def reload(self, undo=None):
        try:
            self.reload_checked()
        except BaseException:
            if undo:
                undo()
            raise

    def reload_checked(self):
        code, output, error = self.nginx_test()
        if code != 0:
            self.drop_limits()
            fail('nginx did not accept the configuration.', 'refused', printable(error or output, 1500))
        self.new_limits = False
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        if systemctl:
            if self.text([systemctl, 'is-active', '--quiet', 'nginx.service'])[0] == 0:
                self.changed([systemctl, 'reload', 'nginx.service'], 60)
            else:
                self.changed([systemctl, 'enable', '--now', 'nginx.service'], 60)
        elif self.tool('rc-service'):
            self.changed([self.tool('rc-service'), 'nginx', 'reload' if self.nginx_running() else 'start'], 60)
        else:
            self.changed([self.need('nginx'), '-s', 'reload'] if self.nginx_running() else [self.need('nginx')], 60)

    def ipv6(self):
        try:
            with open(self.path('proc/net/if_inet6'), encoding='ascii', errors='replace') as handle:
                return bool(handle.read(4096).strip())
        except OSError:
            return False

    def listen(self, port, extra=''):
        lines = ['    listen ' + port + extra + ';']
        if self.ipv6():
            lines.append('    listen [::]:' + port + extra + ';')
        return lines

    def render(self, settings):
        http, https = self.web_ports()
        name, aliases, root = settings['name'], settings.get('aliases') or [], settings['root']
        names = ' '.join([name] + aliases)
        if self.php_path(settings.get('php') or '') and not os.path.exists(self.path(settings['php'].lstrip('/'))):
            settings = dict(settings, php=self.php_socket() or settings['php'])
        lines = ['',
                 '# Managed by Nito. Changes made here are overwritten when Nito updates this website.']
        acme = ['    location ^~ /.well-known/acme-challenge/ {', '        root ' + root + ';', '        default_type "text/plain";', '    }']
        body = ['    server_name ' + names + ';', '    access_log /var/log/nginx/' + name + '.access.log;', '    error_log /var/log/nginx/' + name + '.error.log;',
                '    server_tokens off;', '    client_max_body_size 64m;']
        if self.ensure_limits():
            body += ['    limit_req zone=nito_requests burst=50 nodelay;', '    limit_req_status 429;', '    limit_conn nito_connections 60;', '    limit_conn_status 429;']
        body += ['    add_header X-Content-Type-Options nosniff always;', '    add_header Referrer-Policy strict-origin-when-cross-origin always;']
        if settings.get('kind') != 'proxy':
            body.append('    add_header X-Frame-Options SAMEORIGIN always;')
        body += acme
        if settings.get('kind') == 'proxy':
            body += ['    location / {', '        proxy_pass ' + settings['upstream'] + ';', '        proxy_http_version 1.1;',
                     '        proxy_set_header Host $host;', '        proxy_set_header X-Real-IP $remote_addr;',
                     '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;', '        proxy_set_header X-Forwarded-Proto $scheme;']
            if settings.get('websocket'):
                body += ['        proxy_set_header Upgrade $http_upgrade;', '        proxy_set_header Connection "upgrade";', '        proxy_read_timeout 3600s;']
            body += ['    }']
        else:
            php = settings.get('php') or ''
            body += ['    root ' + root + ';', '    index ' + ('index.php ' if php else '') + 'index.html index.htm;',
                     '    location / {', '        try_files $uri $uri/ ' + ('/index.php?$query_string' if php else '=404') + ';', '    }']
            if php:
                body += ['    location ~ \\.php$ {', '        try_files $uri =404;', '        include fastcgi_params;',
                         '        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;']
                command = self.mail_command(name, settings['mail']) if settings.get('mail') else ['/usr/sbin/sendmail', '-t', '-i']
                body.append('        fastcgi_param PHP_ADMIN_VALUE "sendmail_path=' + ' '.join(command) + '";')
                body += ['        fastcgi_pass ' + ('unix:' + php if php.startswith('/') else php) + ';', '    }']
            body += ['    location ~ /\\.(?!well-known) {', '        deny all;', '    }']
        own = settings.get('ownCertificate') or ''
        if settings.get('tls') and (settings.get('certificate') or own):
            live = '/' + LETSENCRYPT + '/live/' + settings['certificate']
            chain, private = (own, settings.get('ownKey') or '') if own else (live + '/fullchain.pem', live + '/privkey.pem')
            version = tuple(int(part) for part in (self.nginx_version() or '0').split('.') if part.isdigit())
            modern = version >= (1, 25, 1)
            lines += ['server {'] + self.listen(str(http))
            if settings.get('allowHttp'):
                lines += body
            else:
                target = '$host' + (':%d' % https if https != 443 else '')
                lines += ['    server_name ' + names + ';', '    server_tokens off;'] + acme
                lines += ['    location / {', '        add_header Cache-Control "no-store" always;',
                          '        return 301 https://' + target + '$request_uri;', '    }']
            lines += ['}', '', 'server {'] + self.listen(str(https), ' ssl' if modern else ' ssl http2')
            if modern:
                lines.append('    http2 on;')
            lines += ['    ssl_certificate ' + chain + ';', '    ssl_certificate_key ' + private + ';']
            lines += ['    ssl_protocols TLSv1.2 TLSv1.3;', '    ssl_ciphers ' + TLS_CIPHERS + ';',
                      '    ssl_prefer_server_ciphers off;', '    ssl_session_tickets off;',
                      '    ssl_session_cache shared:NitoSSL:10m;', '    ssl_session_timeout 1h;']
            if version >= (1, 15, 3):
                lines.append('    ssl_early_data off;')
            if settings.get('allowHttp') or (http, https) != (80, 443):
                lines.append('    add_header Strict-Transport-Security "max-age=0" always;')
            else:
                lines.append('    add_header Strict-Transport-Security "max-age=31536000" always;')
            lines += body + ['}', '']
        else:
            lines += ['server {'] + self.listen(str(http)) + body + ['}', '']
        rest = '\n'.join(lines[1:])
        stored = dict(settings, sha=hashlib.sha256(rest.encode('utf-8')).hexdigest())
        return MARK + json.dumps(stored, separators=(',', ':'), sort_keys=True) + '\n' + rest

    def valid_names(self, action):
        name = action.get('name')
        aliases = action.get('aliases', [])
        if not isinstance(name, str) or not DOMAIN.fullmatch(name) or len(name) > NAME_LIMIT or not isinstance(aliases, list) or len(aliases) > 20:
            fail('Enter a valid domain name such as example.com.', 'invalid')
        for alias in aliases:
            if not isinstance(alias, str) or not DOMAIN.fullmatch(alias) or len(alias) > NAME_LIMIT + 4 or alias == name:
                fail('Enter a valid domain name such as example.com.', 'invalid')
        return name, list(dict.fromkeys(aliases))

    def valid_root(self, value, name):
        if value in (None, ''):
            value = '/' + WEB_ROOT + '/' + name + '/html'
        if not isinstance(value, str) or not FOLDER.fullmatch(value) or '/../' in value + '/' or '//' in value or value.rstrip('/') in RESERVED:
            fail('Enter an absolute folder such as /var/www/example.com/html.', 'invalid')
        return value.rstrip('/')

    @staticmethod
    def proxy_ip(value):
        try:
            ip = ipaddress.ip_address(value.split('%', 1)[0])
            return getattr(ip, 'ipv4_mapped', None) or ip
        except ValueError:
            if re.fullmatch(r'[0-9a-fA-FxX.]+', value):
                try:
                    return ipaddress.IPv4Address(socket.inet_aton(value))
                except OSError:
                    pass
        return None

    def proxy_local(self, host, names):
        if host in names or host in ('localhost', 'localhost.localdomain', 'ip6-localhost') or host.endswith('.localhost'):
            return True
        ip = self.proxy_ip(host)
        addresses = {ip} if ip else set()
        if not ip and not host.startswith('-') and self.tool('getent'):
            for database in ('ahosts', 'hosts'):
                code, text, error = self.text([self.tool('getent'), database, host], 6)
                if not code:
                    addresses.update(self.proxy_ip(line.split()[0]) for line in text.splitlines() if line.split())
                    addresses.discard(None)
                    if addresses:
                        break
        if not addresses:
            return False
        if any(ip.is_loopback or ip.is_unspecified for ip in addresses):
            return True
        if self.tool('ip'):
            code, text, error = self.text([self.tool('ip'), '-o', 'address', 'show'], 6)
            if not code:
                return any(self.proxy_ip(value) in addresses for value in re.findall(r'\binet6?\s+([^/\s]+)', text))
        if self.tool('hostname'):
            code, text, error = self.text([self.tool('hostname'), '-I'], 6)
            return not code and any(self.proxy_ip(value) in addresses for value in text.split())
        return False

    def guard_proxy(self, upstream, names, ports):
        match = UPSTREAM.fullmatch(upstream)
        if not match:
            return
        host = match[1].strip('[]').lower()
        port = int(match[2][1:]) if match[2] else (443 if upstream.startswith('https:') else 80)
        if port in ports and self.proxy_local(host, names):
            fail('The proxy points back to nginx. Choose another address or port.', 'blocked')

    def check_proxy(self, upstream, names, tls, before, existing=''):
        http, https = self.web_ports()
        ports = {http}
        if tls:
            ports.add(https)
        for site in before['sites']:
            if site['file'] != existing and site['enabled']:
                ports.update(int(port) for port in site['ports'] if port.isdigit())
        self.guard_proxy(upstream, names, ports)

    def guard_proxy_text(self, text):
        for server in nginx_find(nginx_tree(text), 'server'):
            items = server['children'] or []
            names = [name.lower() for item in items if item['name'] == 'server_name' for name in item['args']]
            ports = set()
            for item in items:
                if item['name'] == 'listen' and item['args']:
                    value = item['args'][0].rsplit(':', 1)[-1]
                    if re.fullmatch('[0-9]{1,5}', value):
                        ports.add(int(value))
            for proxy in nginx_find(items, 'proxy_pass'):
                if proxy['args']:
                    self.guard_proxy(proxy['args'][0], names, ports or {80})

    @staticmethod
    def http_access(action, default=False):
        allow = action.get('allowHttp', default)
        if type(allow) is not bool or (allow and action.get('certificate') in (None, '', 'none')):
            fail('The server management request is invalid.', 'invalid')
        return allow

    @staticmethod
    def mail_command(name, mail):
        if mail['mode'] == 'postfix':
            return ['/usr/sbin/sendmail', '-t', '-i', '-f', mail['sender']]
        if mail['mode'] == 'smtp':
            return ['/usr/bin/msmtp', '-C', '/' + MSMTP_DIR + '/' + name + '.conf', '-t']
        return ['/bin/false']

    def postfix_present(self):
        return os.path.exists(self.path('usr/sbin/postfix')) and os.path.exists(self.path('usr/sbin/sendmail'))

    def msmtp_present(self):
        return os.path.exists(self.path('usr/bin/msmtp'))

    def mail_files(self, name):
        folder = self.path(MSMTP_DIR)
        return os.path.join(folder, name + '.conf'), os.path.join(folder, name + '.secret')

    def mail_action(self, action, name, old, php):
        if not php:
            return None, None
        wanted = action.get('mail')
        if wanted is None:
            return old, None
        if not isinstance(wanted, dict):
            fail('The server management request is invalid.')
        sender = wanted.get('sender', '')
        if wanted.get('mode') != 'off' and (not isinstance(sender, str) or not EMAIL.fullmatch(sender)):
            fail('Enter a valid sender address.', 'invalid')
        if wanted.get('mode') == 'postfix' and not self.postfix_present():
            fail('Postfix is not installed on this server.', 'blocked')
        mail = self.stored_mail({key: value for key, value in wanted.items() if key != 'password'})
        if not mail:
            fail('Check the SMTP server, the port and the user name.', 'invalid')
        password = wanted.get('password', '')
        if mail['mode'] != 'smtp':
            return mail, None
        if not isinstance(password, str) or len(password) > 256 or re.search(r'[\x00-\x1f\x7f]', password):
            fail('Use at most 256 characters for the password, without control characters.', 'invalid')
        secret = self.mail_files(name)[1]
        kept = (old and old.get('mode') == 'smtp' and old.get('user') == mail['user']
                and old.get('host', '').lower() == mail['host'].lower() and not os.path.islink(secret) and os.path.isfile(secret))
        if mail['user'] and not password and not kept:
            fail('Enter the password of the SMTP server.', 'invalid')
        return mail, password or None

    def store_mail(self, name, mail, password):
        config, secret = self.mail_files(name)
        if any(os.path.islink(p) for p in (os.path.dirname(config), config, secret)):
            fail('The server operation could not be completed safely.')
        previous = {}
        for path in (config, secret):
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, 'rb') as handle:
                    info = os.stat(path)
                    previous[path] = (handle.read(), info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        folder = self.path(MSMTP_DIR)

        def undo():
            if previous and not os.path.isdir(folder):
                os.makedirs(folder, mode=0o750)
                os.chown(folder, self.owner, previous[config if config in previous else secret][2])
                os.chmod(folder, 0o750)
            for path in (config, secret):
                if path in previous:
                    data, uid, gid, mode = previous[path]
                    self.write_private(path, data, uid, gid, mode)
                elif os.path.lexists(path):
                    os.unlink(path)
        try:
            self.update_mail_files(name, mail, password, folder, config, secret)
        except BaseException:
            undo()
            raise
        return undo

    def update_mail_files(self, name, mail, password, folder, config, secret):
        if not mail or mail['mode'] != 'smtp':
            for path in (config, secret):
                if os.path.lexists(path):
                    os.unlink(path)
            if os.path.isdir(folder) and not os.listdir(folder):
                os.rmdir(folder)
            return
        user = self.web_user()
        try:
            entry = pwd.getpwnam(user)
            uid, gid = entry.pw_uid, entry.pw_gid
        except KeyError:
            fail('The user of the web server was not found on this server.', 'blocked')
        os.makedirs(folder, mode=0o750, exist_ok=True)
        if os.path.islink(folder):
            fail('The server operation could not be completed safely.')
        os.chown(folder, self.owner, gid)
        os.chmod(folder, 0o750)
        trust = '/etc/ssl/certs/ca-certificates.crt' if os.path.isfile(self.path('etc/ssl/certs/ca-certificates.crt')) else 'system'
        lines = ['# Managed by Nito: the mail of the website %s.' % name, 'defaults', 'syslog LOG_MAIL', 'account default',
                 'host ' + mail['host'], 'port %d' % mail['port'], 'tls on', 'tls_starttls ' + ('on' if mail['security'] == 'starttls' else 'off'),
                 'tls_trust_file ' + trust, 'auth ' + ('on' if mail['user'] else 'off')]
        if mail['user']:
            lines += ['user ' + mail['user'], 'passwordeval /bin/cat /' + MSMTP_DIR + '/' + name + '.secret']
        lines += ['from ' + mail['sender'], 'add_missing_from_header on', '']
        self.write_private(config, '\n'.join(lines).encode(), self.owner, gid, 0o640)
        if not mail['user']:
            if os.path.lexists(secret):
                os.unlink(secret)
        elif password:
            self.write_private(secret, password.encode('utf-8'), uid, gid, 0o600)
        elif os.path.isfile(secret):
            os.chown(secret, uid, gid)
            os.chmod(secret, 0o600)

    def own_sendmail_paths(self, before, skip, rollback):
        for site in before['sites']:
            settings = site.get('settings') or {}
            if site['file'] == skip or not site.get('managed') or site.get('edited') or not settings.get('php'):
                continue
            path = self.path(site['file'])
            text = self.read_text(path, 1 << 20)
            if 'sendmail_path=' in text:
                continue
            self.write_site(path, self.render(settings), True)
            rollback.callback(self.write_site, path, text, True)

    def write_private(self, path, data, uid, gid, mode):
        temporary = None
        try:
            with tempfile.NamedTemporaryFile('wb', dir=os.path.dirname(path), delete=False) as handle:
                temporary = handle.name
                os.fchmod(handle.fileno(), 0o600)
                os.fchown(handle.fileno(), uid, gid)
                handle.write(data)
                handle.flush()
                os.fchmod(handle.fileno(), mode)
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def install_msmtp(self):
        if self.msmtp_present():
            return
        try:
            manager, tool = self.package_manager()
        except Error:
            fail('msmtp is not installed and this server has no package manager Nito can use.', 'blocked')
        if manager == 'apt':
            wait = ['-o', 'DPkg::Lock::Timeout=600'] if self.waits(manager, tool) else []
            command = [tool, '-y', '--no-remove'] + wait + ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'install', 'msmtp']
        elif manager == 'zypper':
            command = [tool, '--non-interactive', 'install', 'msmtp']
        elif manager == 'pacman':
            command = [tool, '-S', '--noconfirm', '--needed', 'msmtp']
        elif manager == 'apk':
            command = [tool, '--wait', '3600', 'add', 'msmtp']
        else:
            command = [tool, '-y', 'install', 'msmtp']
        holder, busy = self.holder(manager), self.manager_busy(manager)
        if busy and not holder and not self.waits(manager, command[0]):
            fail('The package manager is busy on this server. Try again later.', 'refused', busy)
        self.begin_task('msmtp', manager, self.runner('package_job_msmtp', json.dumps(command)))

    def package_job_msmtp(self, argument):
        command = json.loads(argument)
        sys.stdout.flush()
        if os.path.basename(command[0]) == 'apt-get':
            if subprocess.call([command[0], '-o', 'APT::Update::Error-Mode=any', 'update'], stdin=subprocess.DEVNULL):
                return 1
        if subprocess.call(command, stdin=subprocess.DEVNULL) != 0:
            return 1
        print('Done')
        sys.stdout.flush()
        return 0

    def test_mail(self, site, action):
        settings = site.get('settings') or {}
        mail = settings.get('mail') or {}
        if not site.get('managed') or not settings.get('php') or mail.get('mode') not in ('postfix', 'smtp'):
            fail('The server management request is invalid.')
        target = action.get('to')
        if not isinstance(target, str) or not EMAIL.fullmatch(target):
            fail('Enter a valid mail address.', 'invalid')
        if mail['mode'] == 'smtp' and not self.msmtp_present():
            fail('msmtp is not installed on this server yet.', 'blocked')
        message = ('From: <%s>\nTo: <%s>\nSubject: Nito test mail\nDate: %s\nMessage-ID: <%s@%s>\nMIME-Version: 1.0\n'
                   'Content-Type: text/plain; charset=utf-8\n\nThis test mail was sent by Nito for the website %s.\n'
                   % (mail['sender'], target, time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime()), secrets.token_hex(12),
                      settings['name'], settings['name']))
        user = self.web_user()
        switch = self.tool('runuser')
        prefix = [switch, '-u', user, '--'] if switch else [self.need('setpriv'), '--reuid=' + user, '--regid=' + user, '--init-groups', '--']
        code, output, error = self.run(prefix + [self.path(part) if index == 0 else part for index, part in
                                                 enumerate(self.mail_command(settings['name'], mail))], message.encode(), 60)
        if code != 0:
            fail('The test mail was not accepted.', 'refused', printable(error or output))

    def create(self, action, before):
        if not before['nginx'] or not before['layout']:
            fail('nginx is not installed on this server.', 'blocked')
        layout = self.layout()
        name, aliases = self.valid_names(action)
        root = self.valid_root(action.get('root'), name)
        settings = {'name': name, 'aliases': aliases, 'root': root, 'kind': 'proxy' if action['kind'] == 'proxy' else 'site', 'tls': False, 'certificate': ''}
        settings['allowHttp'] = self.http_access(action)
        if settings['kind'] == 'proxy':
            upstream = action.get('upstream')
            if not isinstance(upstream, str) or not UPSTREAM.fullmatch(upstream) or not self.valid_port(upstream) or not self.valid_host(upstream):
                fail('Enter the address of the application such as http://127.0.0.1:3000.', 'invalid')
            self.check_proxy(upstream, [name] + aliases, action.get('certificate') not in (None, '', 'none'), before)
            settings['upstream'] = upstream.rstrip('/') if upstream.count('/') == 3 and upstream.endswith('/') else upstream
            settings['websocket'] = bool(action.get('websocket'))
        elif action.get('php'):
            socket = before.get('phpSocket') or self.php_socket()
            if not socket:
                fail('PHP-FPM is not running on this server, so PHP cannot be enabled for this website.', 'blocked')
            settings['php'] = socket
        mail, password = self.mail_action(action, name, None, settings.get('php'))
        if mail:
            settings['mail'] = mail
        settings.update(ownCertificate='', ownKey='')
        if action.get('certificate') not in (None, '', 'none', 'own', 'upload'):
            fail('The server management request is invalid.')
        if action.get('certificate') == 'own':
            settings['ownCertificate'], settings['ownKey'] = self.valid_own(action)
            settings['tls'] = True
        for site in before['sites']:
            if site['id'] == name or name in site['names'] or any(alias in site['names'] for alias in aliases):
                fail('A website with this name already exists.', 'exists')
        path = self.site_path(layout, name)
        if os.path.lexists(path) or (layout['kind'] == 'sites' and os.path.lexists(os.path.join(self.path(layout['enabled']), os.path.basename(path)))):
            fail('A website with this name already exists.', 'exists')
        with ExitStack() as rollback:
            if action.get('certificate') == 'upload':
                (settings['ownCertificate'], settings['ownKey']), drop_files = self.store_upload(action, name)
                rollback.callback(drop_files)
                settings['tls'] = True
            self.make_root(root, settings['kind'] == 'proxy')
            self.selinux(settings)
            os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
            if mail and mail['mode'] == 'smtp':
                rollback.callback(self.store_mail(name, mail, password))
            if settings.get('php'):
                self.own_sendmail_paths(before, None, rollback)
            self.write_site(path, self.render(settings))
            rollback.callback(os.unlink, path)
            if layout['kind'] == 'sites':
                link = os.path.join(self.path(layout['enabled']), os.path.basename(path))
                os.symlink(path, link)
                rollback.callback(os.unlink, link)
            self.reload()
            rollback.pop_all()
        if mail and mail['mode'] == 'smtp':
            self.install_msmtp()
        if settings['kind'] == 'site':
            return self.web_ports() if settings['tls'] else self.web_ports()[:1]

    def valid_own(self, action):
        certificate, key = action.get('ownCertificate'), action.get('ownKey')
        if not isinstance(certificate, str) or not isinstance(key, str) or not PEM_FILE.fullmatch(certificate) or not PEM_FILE.fullmatch(key) \
                or '/../' in certificate + '/' or '/../' in key + '/':
            fail('Enter the certificate file and the key file as absolute paths on the server.', 'invalid')
        paths = (self.path(certificate.lstrip('/')), self.path(key.lstrip('/')))
        if any(not os.path.isfile(path) for path in paths):
            fail('The certificate file or the key file was not found on the server.', 'invalid')
        openssl = self.tool('openssl')
        if openssl:
            if self.text([openssl, 'x509', '-in', paths[0], '-noout'])[0] != 0:
                fail('The certificate file is not a PEM certificate.', 'invalid')
            if self.text([openssl, 'pkey', '-in', paths[1], '-noout'])[0] != 0:
                fail('The key file is not a PEM private key without a passphrase.', 'invalid')
            public = self.text([openssl, 'x509', '-in', paths[0], '-noout', '-pubkey'])
            private = self.text([openssl, 'pkey', '-in', paths[1], '-pubout'])
            if public[0] == 0 and private[0] == 0 and public[1].strip() != private[1].strip():
                fail('The key file does not belong to the certificate.', 'invalid')
        self.guard_key(paths[1])
        return certificate, key

    def guard_key(self, path):
        if os.path.islink(path):
            fail('The key file must not be a link.', 'invalid')
        status = os.stat(path)
        mode = stat.S_IMODE(status.st_mode)
        wanted = 0o600 if status.st_uid == 0 else mode & ~0o027
        if wanted != mode:
            os.chmod(path, wanted)

    def edit(self, site, action, before):
        if not site.get('managed'):
            fail('Only a website made by Nito can be edited here.', 'blocked')
        old = site['settings']
        name = old['name']
        _, aliases = self.valid_names(dict(action, name=name))
        root = self.valid_root(action.get('root'), name)
        settings = dict(old, aliases=aliases, root=root)
        if old['kind'] == 'proxy':
            upstream = action.get('upstream')
            if not isinstance(upstream, str) or not UPSTREAM.fullmatch(upstream) or not self.valid_port(upstream) or not self.valid_host(upstream):
                fail('Enter the address of the application such as http://127.0.0.1:3000.', 'invalid')
            self.check_proxy(upstream, [name] + aliases, action.get('certificate') not in (None, '', 'none'), before, site['file'])
            settings['upstream'] = upstream.rstrip('/') if upstream.count('/') == 3 and upstream.endswith('/') else upstream
            settings['websocket'] = bool(action.get('websocket'))
        elif action.get('php'):
            socket = before.get('phpSocket') or self.php_socket()
            if not socket:
                fail('PHP-FPM is not running on this server, so PHP cannot be enabled for this website.', 'blocked')
            settings['php'] = socket
        else:
            settings['php'] = ''
        mail, password = self.mail_action(action, name, old.get('mail'), settings['php'])
        settings.pop('mail', None)
        if mail:
            settings['mail'] = mail
        for other in before['sites']:
            if other['file'] != site['file'] and any(alias in other['names'] for alias in aliases):
                fail('A website with this name already exists.', 'exists')
        had = bool(old['tls'] and (old['certificate'] or old['ownCertificate']))
        choice = action.get('certificate')
        settings['allowHttp'] = self.http_access(action, had and choice != 'none' and old.get('allowHttp', False))
        if choice == 'keep':
            if not had:
                fail('The server management request is invalid.')
        elif choice == 'none':
            settings.update(tls=False, certificate='', ownCertificate='', ownKey='')
        elif choice == 'own':
            certificate, key = self.valid_own(action)
            settings.update(tls=True, certificate='', ownCertificate=certificate, ownKey=key)
        elif choice != 'upload':
            fail('The server management request is invalid.')
        replaced = had and choice != 'keep' and (choice in ('none', 'upload') or old['certificate'] or old['ownCertificate'] != settings['ownCertificate']
                                                  or old['ownKey'] != settings['ownKey'])
        if replaced and not action.get('removeOld'):
            fail('The website already has a certificate. Confirm that it may be replaced.', 'invalid')
        with ExitStack() as rollback:
            if choice == 'upload':
                (certificate, key), drop_files = self.store_upload(action, name)
                rollback.callback(drop_files)
                settings.update(tls=True, certificate='', ownCertificate=certificate, ownKey=key)
            if root != old['root']:
                self.make_root(root, old['kind'] == 'proxy')
            self.selinux(settings)
            path = self.path(site['file'])
            previous = self.read_text(path, 1 << 20)
            changed_mail = ('mail' in action and settings['php']) or (not settings['php'] and (old.get('mail') or {}).get('mode') == 'smtp')
            if changed_mail:
                rollback.callback(self.store_mail(name, mail, password))
            if settings['php']:
                self.own_sendmail_paths(before, site['file'], rollback)
            self.write_site(path, self.render(settings))
            rollback.callback(self.write_site, path, previous)
            self.reload()
            rollback.pop_all()
        if mail and mail['mode'] == 'smtp':
            self.install_msmtp()
        if replaced and old['certificate'] and not self.certificate_used(old['certificate']):
            self.delete_certificate(old['certificate'])
        if replaced and old['ownCertificate'] != settings['ownCertificate']:
            self.drop_upload(old['ownCertificate'])
        if settings['tls'] and settings['allowHttp'] and not old.get('allowHttp'):
            return self.web_ports()
        if settings['tls'] and (not had or replaced):
            return self.web_ports()[1:]

    @staticmethod
    def valid_host(upstream):
        host = upstream.split('//', 1)[1].split('/', 1)[0]
        if host.startswith('['):
            return True
        host = host.rsplit(':', 1)[0] if ':' in host else host
        return all(label and not label.startswith('-') and not label.endswith('-') for label in host.split('.'))

    @staticmethod
    def valid_port(upstream):
        match = re.search(r':([0-9]{1,5})(?:/|\Z)', upstream.split('//', 1)[1])
        return not match or 0 < int(match.group(1)) < 65536

    def make_root(self, root, proxy):
        path = self.path(root)
        existed = os.path.isdir(path)
        user = self.web_user()
        try:
            account = pwd.getpwnam(user)
            owner = (account.pw_uid, account.pw_gid)
        except KeyError:
            owner = (0, 0)
        missing = []
        probe = path
        while not os.path.isdir(probe) and probe != self.root and len(probe) > 1:
            missing.append(probe)
            probe = os.path.dirname(probe)
        os.makedirs(path, mode=0o755, exist_ok=True)
        for folder in missing:
            if owner != (0, 0) and '/' + os.path.relpath(folder, self.root) not in RESERVED:
                os.chown(folder, *owner)
        index = os.path.join(path, 'index.html')
        if not existed and not proxy and not os.path.exists(index):
            with open(index, 'x', encoding='utf-8') as handle:
                handle.write('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n'
                             '<title>Website</title>\n</head>\n<body>\n<p>This website is ready.</p>\n</body>\n</html>\n')
            os.chmod(index, 0o644)
            if owner != (0, 0):
                os.chown(index, *owner)

    def selinux(self, settings):
        try:
            with open(self.path('sys/fs/selinux/enforce'), 'rb') as handle:
                if handle.read(1) != b'1':
                    return
        except OSError:
            return
        root = settings.get('root') or ''
        if settings.get('kind') == 'proxy':
            setsebool = self.tool('setsebool')
            if setsebool:
                self.text([setsebool, '-P', 'httpd_can_network_connect', 'on'], 120)
            return
        if not root or any(root.startswith(prefix) for prefix in SELINUX_ROOTS):
            return
        semanage, restorecon, chcon = self.tool('semanage'), self.tool('restorecon'), self.tool('chcon')
        if semanage and restorecon:
            self.text([semanage, 'fcontext', '-a', '-t', 'httpd_sys_content_t', root + '(/.*)?'], 120)
            self.text([restorecon, '-R', root], 120)
        elif chcon:
            self.text([chcon, '-R', '-t', 'httpd_sys_content_t', root], 120)

    def links_to(self, layout, path):
        real = os.path.realpath(path)
        return [link for link in sorted(glob.glob(self.path(layout['enabled'] + '/*'))) if os.path.islink(link) and os.path.realpath(link) == real]

    def switch(self, site, enable):
        if site['enabled'] == enable:
            return
        layout = self.layout()
        path = self.path(site['file'])
        if layout['kind'] == 'sites':
            links = [(link, os.readlink(link)) for link in self.links_to(layout, path)]
            if enable and os.path.dirname(path) == self.path(layout['available']):
                link = os.path.join(self.path(layout['enabled']), os.path.basename(path))
                if os.path.lexists(link):
                    fail('A website with this name already exists.', 'exists')
                os.symlink(path, link)
                self.reload(lambda: os.unlink(link))
                return
            if not enable and os.path.dirname(path) == self.path(layout['enabled']):
                target = os.path.join(self.path(layout['available']), os.path.basename(path))
                if os.path.lexists(target):
                    fail('A website with this name already exists.', 'exists')
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                os.rename(path, target)
                self.reload(lambda: os.rename(target, path))
                return
            if not enable and links:
                for link, _ in links:
                    os.unlink(link)

                def undo():
                    for link, target in links:
                        os.symlink(target, link)
                self.reload(undo)
                return
        target = path[:-4] if enable and path.endswith('.off') else path + '.off' if not enable and not path.endswith('.off') else ''
        if not target:
            fail('The server management request is invalid.')
        if os.path.lexists(target):
            fail('A website with this name already exists.', 'exists')
        os.rename(path, target)
        self.reload(lambda: os.rename(target, path))

    def remove(self, site, action, before):
        layout = self.layout()
        path = self.path(site['file'])
        removed = []
        if layout['kind'] == 'sites':
            for link in self.links_to(layout, path):
                removed.append((link, os.readlink(link), True))
                os.unlink(link)
        removed.append((path, self.read_text(path, 1 << 20), False))
        os.unlink(path)

        def undo():
            for item, content, link in removed:
                if link:
                    os.symlink(content, item)
                else:
                    with open(item, 'w', encoding='utf-8') as handle:
                        handle.write(content)
        self.reload(undo)
        self.drop_upload((site.get('settings') or {}).get('ownCertificate'))
        if site.get('managed') and ((site.get('settings') or {}).get('mail') or {}).get('mode') == 'smtp':
            self.store_mail(site['settings']['name'], None, None)
        folder = (site.get('settings') or {}).get('root') or site.get('root') or ''
        if action.get('deleteFolder') and site.get('managed') and isinstance(folder, str) and folder.startswith('/'):
            root = self.path(folder)
            base = self.path(WEB_ROOT) + '/'
            if root.startswith(base) and os.path.isdir(root) and not os.path.islink(root) and folder.rstrip('/') not in RESERVED:
                shutil.rmtree(root, ignore_errors=True)
                parent = os.path.dirname(root)
                if parent.startswith(base) and os.path.isdir(parent) and not os.listdir(parent):
                    os.rmdir(parent)
        if action.get('deleteCertificate') and site.get('certificate') and site.get('managed'):
            self.delete_certificate(site['certificate'])

    def attach_certificate(self, site, action, before):
        source = action.get('certificate')
        fields = {'ownCertificate', 'ownKey'} if source == 'own' else {'uploadCertificate', 'uploadKey'}
        if (not site.get('managed') or site.get('edited') or not site['enabled'] or site['tls']
                or site.get('certificate') or site.get('ownCertificate') or site['settings']['tls']
                or source not in ('own', 'upload')
                or set(action) - {'kind', 'file', 'certificate', 'allowHttp'} - fields):
            fail('The server management request is invalid.', 'blocked')
        settings = dict(site['settings'], tls=True, certificate='', allowHttp=self.http_access(action))
        if settings['kind'] == 'proxy':
            self.check_proxy(settings['upstream'], site['names'], True, before, site['file'])
        path = self.path(site['file'])
        previous = self.read_text(path, 1 << 20)
        with ExitStack() as rollback:
            if source == 'own':
                settings['ownCertificate'], settings['ownKey'] = self.valid_own(action)
            else:
                (settings['ownCertificate'], settings['ownKey']), undo = self.store_upload(action, settings['name'])
                rollback.callback(undo)
            self.write_site(path, self.render(settings))
            rollback.callback(self.write_site, path, previous)
            self.reload()
            rollback.pop_all()
        return self.web_ports() if settings['allowHttp'] else self.web_ports()[1:]

    def certificate(self, site, action, before):
        if site.get('managed') and before['httpPort'] != 80 and action.get('forwarded80') is not True:
            fail('Public port 80 must forward to the HTTP port for Let’s Encrypt.', 'blocked')
        certbot = self.certbot_tool()
        if not certbot:
            fail('Certbot is not installed on this server.', 'blocked')
        if not site['enabled']:
            fail('Put the website online first; the certificate authority must reach it.', 'blocked')
        if site['kind'] == 'proxy':
            self.check_proxy(site['upstream'], site['names'], True, before, site['file'])
        names = site['names']
        if not names or any(not DOMAIN.fullmatch(name) or '.' not in name for name in names):
            fail('The website needs a full domain name for a certificate.', 'blocked')
        email = action.get('email', '')
        if not isinstance(email, str) or (email and not EMAIL.fullmatch(email)):
            fail('Enter a valid email address or leave it empty.', 'invalid')
        command = [certbot, '--non-interactive', '--agree-tos', '--no-eff-email'] + (['-m', email] if email else ['--register-unsafely-without-email'])
        for name in names:
            command += ['-d', name]
        if site.get('managed'):
            root = site['settings'].get('root') or site['root']
            name = site['name']
            if not site.get('certificate') and not any(os.path.lexists(self.path(LETSENCRYPT + path)) for path in ('/renewal/' + name + '.conf', '/live/' + name)):
                code, options, _ = self.text([certbot, '--help', 'all'])
                if code == 0 and '--key-type' in options and '--elliptic-curve' in options:
                    command += ['--key-type', 'ecdsa', '--elliptic-curve', 'secp384r1']
            command = [command[0], 'certonly', '--webroot', '-w', root] + command[1:] + ['--cert-name', site['name'], '--deploy-hook', 'systemctl reload nginx || nginx -s reload']
        else:
            if not before.get('certbotNginx'):
                fail('The nginx plugin of Certbot is not installed on this server.', 'blocked')
            command = [command[0], '--nginx'] + command[1:] + (['--redirect'] if action.get('redirect', True) else ['--no-redirect'])
        self.begin_task('certificate ' + site['file'], '', self.runner('certificate_job', json.dumps({'command': command, 'file': site['file'], 'managed': bool(site.get('managed'))})))

    def certificate_job(self, argument):
        task = json.loads(argument)
        sys.stdout.flush()
        if subprocess.call(task['command'], stdin=subprocess.DEVNULL) != 0:
            return 1
        self.tools = {}
        if task['managed']:
            present, layout, certificates, sites = self.inventory()
            site = next((item for item in sites if item['file'] == task['file']), None)
            if not site or not site.get('settings'):
                print('The website is gone.')
                return 1
            settings = dict(site['settings'], tls=True, certificate=site['settings'].get('name') or site['name'])
            if settings['certificate'] not in certificates:
                found = next((item for item in certificates.values() if set(site['names']) <= set(item['domains'])), None)
                if not found:
                    print('The certificate was not found after Certbot finished.')
                    return 1
                settings['certificate'] = found['name']
            path = self.path(site['file'])
            previous = self.read_text(path, 1 << 20)
            self.write_site(path, self.render(settings))
            try:
                self.reload(lambda: self.write_site(path, previous))
            except Error as error:
                print(str(error) + '\n' + error.detail)
                return 1
        try:
            if not self.enable_renewal():
                print('Automatic renewal: no Certbot timer or cron job found on this server.')
        except Error as error:
            print('Automatic renewal: ' + str(error))
        return self.finish_job(self.web_ports()[1:] if task['managed'] else (443,))

    def remove_certificate(self, site, before):
        name = site.get('certificate')
        if not name and not site.get('ownCertificate'):
            fail('The server management request is invalid.')
        if site.get('managed'):
            settings = dict(site['settings'], tls=False, allowHttp=False, certificate='', ownCertificate='', ownKey='')
            path = self.path(site['file'])
            previous = self.read_text(path, 1 << 20)
            self.write_site(path, self.render(settings))
            self.reload(lambda: self.write_site(path, previous))
            if not name:
                self.drop_upload(site['settings'].get('ownCertificate'))
                return
        elif self.certificate_used(name):
            fail('The configuration of this website still uses the certificate. Remove the ssl lines first.', 'blocked')
        self.delete_certificate(name)

    def certificate_used(self, name):
        needle = '/live/' + name + '/'
        for path in glob.glob(self.path(NGINX_DIR + '/**/*'), recursive=True):
            if os.path.isfile(path) and needle in self.read_text(path, 1 << 20):
                return True
        return False

    def delete_certificate(self, name):
        certbot = self.certbot_tool()
        if not certbot or not re.fullmatch(r'[A-Za-z0-9._-]{1,253}', name):
            fail('Certbot is not installed on this server.', 'blocked')
        self.changed([certbot, 'delete', '--non-interactive', '--cert-name', name], 70)

    def package_installed(self, manager, name):
        if manager == 'apt':
            code, output, error = self.text([self.need('dpkg-query'), '-W', '-f=${db:Status-Abbrev}', name], 30)
            return code == 0 and output.startswith('ii')
        if manager in ('dnf', 'yum', 'microdnf', 'tdnf', 'zypper'):
            return self.text([self.need('rpm'), '-q', name], 30)[0] == 0
        if manager == 'pacman':
            return self.text([self.need('pacman'), '-Q', name], 30)[0] == 0
        if manager == 'apk':
            return self.text([self.need('apk'), 'info', '-e', name], 30)[0] == 0
        return False

    def removal(self, packages, allowed):
        manager, tool = self.package_manager()
        names = [name for name in packages if self.package_installed(manager, name)]
        if not names:
            return manager, None, []
        taken = []
        if manager == 'apt':
            output = self.working([tool, '-s', 'purge'] + names, timeout=120)[1]
            taken = re.findall(r'(?m)^(?:Purg|Remv) (\S+)', output)
            command = [tool, '-y', 'purge'] + names
        elif manager in ('dnf', 'yum'):
            output = self.text([tool, 'remove', '--assumeno'] + names, 120)[1]
            section = ''
            for line in output.splitlines():
                if line.strip().endswith(':') and not line.startswith(' '):
                    section = line.strip().lower()
                elif section.startswith('removing dependent') and line.startswith(' ') and line.split():
                    taken.append(line.split()[0])
            command = [tool, '-y', 'remove'] + names
        elif manager == 'zypper':
            output = self.text([tool, '--non-interactive', 'remove', '--dry-run', '--clean-deps'] + names, 120)[1]
            listing = re.search(r'going to be REMOVED:\n((?: .*\n?)+)', output)
            taken = listing.group(1).split() if listing else []
            command = [tool, '--non-interactive', 'remove', '--clean-deps'] + names
        elif manager == 'pacman':
            command = [tool, '-Rns', '--noconfirm'] + names
        elif manager == 'apk':
            command = [tool, 'del'] + names
        else:
            command = [tool, '-y', 'remove'] + names
        extra = sorted({name for name in taken if name not in names and not any(re.fullmatch(pattern, name) for pattern in allowed)})
        return manager, command, extra

    def uninstall(self, action, before):
        if set(action) != {'kind', 'deleteFolders'} or not isinstance(action['deleteFolders'], bool):
            fail('The server management request is invalid.')
        manager, tool = self.package_manager()
        key = 'dnf' if manager in ('dnf', 'yum', 'microdnf') else manager
        packages = REMOVE_PACKAGES.get(key, [])
        if self.certificates_elsewhere() & {item['name'] for item in before['certificates']}:
            packages = [name for name in packages if 'certbot' not in name]
        manager, command, extra = self.removal(packages, NGINX_PARTS)
        if extra:
            fail('Other programs on this server need these packages. Nito does not remove them.', 'refused', ', '.join(extra[:20]))
        sites = [site['file'] for site in before['sites'] if not site.get('system')]
        if command is None and not sites:
            fail('nginx is not installed on this server.', 'refused')
        if command:
            holder, busy = self.holder(manager), self.manager_busy(manager)
            if busy and not holder and not self.waits(manager, command[0]):
                fail('The package manager is busy on this server. Try again later.', 'refused', busy)
        task = {'command': command, 'deleteFolders': action['deleteFolders'], 'sites': sites}
        self.begin_task('uninstall', manager if command else '', self.runner('uninstall_job', json.dumps(task)))

    def certificates_elsewhere(self):
        names = set()
        for pattern in CERTIFICATE_USERS:
            for path in glob.glob(self.path(pattern)):
                text = self.read_text(path, 1 << 20)
                names.update(re.findall(r'/live/([A-Za-z0-9._-]{1,253})/', text))
                names.update(re.findall(r'"le:([A-Za-z0-9._-]{1,253})"', text))
        return names

    def uninstall_job(self, argument):
        task = json.loads(argument)
        sys.stdout.flush()
        present, layout, certificates, sites = self.inventory()
        certbot = self.certbot_tool()
        elsewhere, done, kept = self.certificates_elsewhere(), set(), []
        for site in sites:
            if site.get('system') or site['file'] not in task['sites']:
                continue
            name = site.get('certificate')
            if name and name in certificates and name not in done:
                done.add(name)
                if name in elsewhere:
                    kept.append(name)
                elif certbot:
                    if not certificates[name]['expired']:
                        print('Revoking the certificate ' + name, flush=True)
                        if subprocess.call([certbot, 'revoke', '--non-interactive', '--cert-name', name, '--reason', 'cessationofoperation',
                                            '--delete-after-revoke'], stdin=subprocess.DEVNULL) != 0:
                            print('The certificate ' + name + ' was not revoked.', flush=True)
                    if os.path.isdir(self.path(LETSENCRYPT + '/live/' + name)):
                        subprocess.call([certbot, 'delete', '--non-interactive', '--cert-name', name], stdin=subprocess.DEVNULL)
            print('Removing the website ' + site['name'], flush=True)
            path = self.path(site['file'])
            if layout and layout['kind'] == 'sites':
                for link in self.links_to(layout, path):
                    os.unlink(link)
            if os.path.isfile(path) and not os.path.islink(path):
                os.unlink(path)
            settings = site.get('settings') or {}
            self.drop_upload(settings.get('ownCertificate'))
            folder = settings.get('root') or site.get('root') or ''
            if site.get('managed') and isinstance(folder, str) and folder.startswith('/'):
                semanage = self.tool('semanage')
                if semanage and not any(folder.startswith(prefix) for prefix in SELINUX_ROOTS) and settings.get('kind') != 'proxy':
                    self.text([semanage, 'fcontext', '-d', folder + '(/.*)?'], 120)
                root, base = self.path(folder), self.path(WEB_ROOT) + '/'
                if (task['deleteFolders'] and root.startswith(base) and os.path.isdir(root) and not os.path.islink(root)
                        and folder.rstrip('/') not in RESERVED):
                    shutil.rmtree(root, ignore_errors=True)
                    parent = os.path.dirname(root)
                    if parent.startswith(base) and os.path.isdir(parent) and not os.listdir(parent):
                        os.rmdir(parent)
        for path in (self.limits_path(), self.path(WEB_PORTS)):
            if path and os.path.isfile(path) and not os.path.islink(path):
                os.unlink(path)
        uploads = self.path(UPLOADS)
        if os.path.isdir(uploads) and not os.path.islink(uploads):
            shutil.rmtree(uploads, ignore_errors=True)
        if task['command']:
            systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
            if systemctl:
                self.text([systemctl, 'disable', '--now', '--', 'nginx.service'], 60)
            elif self.tool('rc-service'):
                self.text([self.tool('rc-service'), 'nginx', 'stop'], 60)
            elif self.nginx_running() and self.tool('nginx'):
                self.text([self.tool('nginx'), '-s', 'quit'], 60)
            print('Removing the packages', flush=True)
            if subprocess.call(task['command'], stdin=subprocess.DEVNULL) != 0:
                return 1
        if kept:
            print('Kept with Certbot, another program uses it: ' + ', '.join(kept), flush=True)
        print('Done')
        sys.stdout.flush()
        return 0

def nginx_main():
    os.umask(0o022)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    login = None
    try:
        login = context()
    except (OSError, KeyError, ValueError):
        pass
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C')
    helper = None
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            fail('The server management request is too large.')
        request = json.loads(raw)
        if not isinstance(request, dict) or request.get('op') not in ('inspect', 'apply') or not isinstance(login, dict):
            fail('The server management request is invalid.')
        if os.geteuid() != 0:
            response = elevate(request, login)
        else:
            request.pop('sudoPassword', None)
            helper = Nginx(login)
            response = helper.handle_nginx(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code, 'detail': error.detail}
        if helper is not None and error.code in ('refused', 'changed', 'blocked', 'invalid', 'exists'):
            try:
                response['state'] = helper.nginx_state()
            except (Error, OSError, ValueError):
                pass
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.TimeoutExpired):
        response = {'ok': False, 'error': 'The server operation could not be completed safely.', 'code': 'denied'}
    output = encoded(response)
    if len(output) > MAX_REQUEST:
        output = encoded({'ok': False, 'error': 'The server response is too large.', 'code': 'unsupported'})
    sys.stdout.buffer.write(output + b'\n')
    sys.stdout.buffer.flush()

if __name__ == '__main__':
    nginx_main()
