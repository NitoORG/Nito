import contextlib
import datetime
import grp
import imaplib
import shutil
import socket
import ssl
import struct
import tempfile
import zlib

JOB_DIRECTORY = 'run/nito-mail'
MAIL_DIR = 'etc/nito-mail'
STATE_FILE = MAIL_DIR + '/state.json'
BACKUP_DIR = MAIL_DIR + '/backup'
TLS_DIR = MAIL_DIR + '/tls'
OWN_CERT, OWN_KEY = TLS_DIR + '/own-cert.pem', TLS_DIR + '/own-key.pem'
POSTFIX_DIR = 'etc/postfix'
MAPS_DIR = POSTFIX_DIR + '/nito'
DOVECOT_DIR = 'etc/dovecot'
DOVECOT_FILE = DOVECOT_DIR + '/conf.d/99-nito.conf'
USERS_FILE = DOVECOT_DIR + '/nito-users'
DENY_FILE = DOVECOT_DIR + '/nito-deny'
VMAIL = 'var/vmail'
LETSENCRYPT = 'etc/letsencrypt'
RENEW_HOOK = LETSENCRYPT + '/renewal-hooks/deploy/nito-mail'
MARK = '# Managed by Nito Mail. Nito writes this file again after every change.'
DKIM_DIR = MAIL_DIR + '/dkim'
DKIM_SELECTOR = 'nito'
DKIM_SOCKET = 'inet:8891@127.0.0.1'
DKIM_MILTER = 'inet:127.0.0.1:8891'
OPENDKIM_CONFIGS = ('etc/opendkim.conf', 'etc/opendkim/opendkim.conf')
WARN_SCRIPT = MAIL_DIR + '/quota-warning.sh'
RESOLV = 'etc/resolv.conf'
DOVECOT_DEFAULTS = {'imaps': True, 'imap': False, 'tls': '1.2', 'quota': 5, 'warn': True, 'rev2': False}
DNS_TYPES = {'A': 1, 'PTR': 12, 'MX': 15, 'TXT': 16}
DOMAIN = re.compile(r'(?=.{4,253}\Z)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z')
LOCAL = re.compile(r'[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?\Z')
EMAIL = re.compile(r'[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,63}\Z')
CERT_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,200}\Z')
HASH = re.compile(r'\$6\$rounds=[0-9]{4,9}\$[A-Za-z0-9./]{16}\$[A-Za-z0-9./]{86}\Z')
SIZES = (10, 25, 50, 100)
QUOTAS = (0, 1, 2, 5, 10, 25, 50, 100)
MAX_QUOTA = 10240
PORTS = (('smtp', 25), ('submission', 587), ('submissions', 465))
ROUNDS = 50000
MAX_MAILBOXES = 2000
MAX_DOMAINS = 200
PACKAGES = {'apt': ['postfix', 'dovecot-core', 'dovecot-imapd', 'dovecot-lmtpd'], 'dnf': ['postfix', 'dovecot'],
            'zypper': ['postfix', 'dovecot'], 'pacman': ['postfix', 'dovecot'], 'apk': ['postfix', 'dovecot', 'dovecot-lmtpd'],
            'xbps': ['postfix', 'dovecot'], 'emerge': ['mail-mta/postfix', 'net-mail/dovecot']}
USER_NAME = re.compile(r'[a-z_][a-z0-9_.-]{0,31}')
MAIL_EXTRA = {'apt': ['opendkim-tools', 'libopendkim11']}
MAIL_PARTS = (r'postfix(-.*)?', r'dovecot(-.*)?', r'opendkim(-.*)?', r'libopendkim.*', r'pigeonhole.*')
CERTBOT_PACKAGES = {'apt': ['certbot'], 'dnf': ['certbot'], 'zypper': ['python3-certbot'], 'pacman': ['certbot'], 'apk': ['certbot'],
                    'xbps': ['certbot'], 'emerge': ['app-crypt/certbot']}
CERTBOT_TIMERS = ('certbot.timer', 'snap.certbot.renew.timer', 'certbot-renew.timer')
DKIM_PACKAGES = {'apt': ['opendkim'], 'dnf': ['opendkim'], 'zypper': ['opendkim'], 'pacman': ['opendkim'], 'apk': ['opendkim'],
                 'xbps': ['opendkim'], 'emerge': ['mail-filter/opendkim']}
FOREIGN_POSTFIX = ('relayhost', 'virtual_mailbox_domains', 'virtual_alias_domains', 'virtual_transport', 'virtual_mailbox_maps',
                   'smtpd_sasl_type', 'smtpd_sasl_path', 'transport_maps', 'relay_domains', 'mailbox_transport', 'mailbox_command',
                   'smtpd_milters', 'non_smtpd_milters')
CRYPT64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
CRYPT_ORDER = ((0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29),
               (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57), (37, 58, 16),
               (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41))

def sha512_crypt(password, salt, rounds=ROUNDS):
    key, seed = password.encode('utf-8'), salt.encode('ascii')[:16]
    alternate = hashlib.sha512(key + seed + key).digest()
    digest = hashlib.sha512(key + seed)
    length = len(key)
    while length > 64:
        digest.update(alternate)
        length -= 64
    digest.update(alternate[:length])
    length = len(key)
    while length:
        digest.update(alternate if length & 1 else key)
        length >>= 1
    result = digest.digest()
    repeated = hashlib.sha512(key * len(key)).digest()
    key_bytes = (repeated * (len(key) // 64 + 1))[:len(key)]
    salted = hashlib.sha512(seed * (16 + result[0])).digest()
    seed_bytes = (salted * (len(seed) // 64 + 1))[:len(seed)]
    for number in range(rounds):
        step = hashlib.sha512(key_bytes if number & 1 else result)
        if number % 3:
            step.update(seed_bytes)
        if number % 7:
            step.update(key_bytes)
        step.update(result if number & 1 else key_bytes)
        result = step.digest()
    text = []
    for first, second, third in CRYPT_ORDER:
        value = (result[first] << 16) | (result[second] << 8) | result[third]
        text.extend(CRYPT64[(value >> shift) & 63] for shift in (0, 6, 12, 18))
    text.extend(CRYPT64[(result[63] >> shift) & 63] for shift in (0, 6))
    prefix = '$6$' if rounds == 5000 else '$6$rounds=%d$' % rounds
    return prefix + seed.decode('ascii') + '$' + ''.join(text)

def new_hash(password):
    salt = ''.join(CRYPT64[byte & 63] for byte in secrets.token_bytes(16))
    return sha512_crypt(password, salt)

def version_tuple(text):
    found = re.match(r'\s*([0-9]+)\.([0-9]+)(?:\.([0-9]+))?', text or '')
    return tuple(int(part or 0) for part in found.groups()) if found else (0, 0, 0)

def dns_name(packet, offset, depth=0):
    labels = []
    while True:
        if offset >= len(packet) or depth > 20:
            raise ValueError('name')
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack('!H', packet[offset:offset + 2])[0] & 0x3FFF
            labels.append(dns_name(packet, pointer, depth + 1)[0])
            return '.'.join(label for label in labels if label), offset + 2
        offset += 1
        if not length:
            return '.'.join(labels), offset
        labels.append(packet[offset:offset + length].decode('ascii', 'replace').lower())
        offset += length

def dns_answers(packet, ident, qtype):
    if len(packet) < 12:
        raise ValueError('short')
    reply, flags, questions, answers = struct.unpack('!HHHH', packet[:8])
    if reply != ident or not flags & 0x8000:
        raise ValueError('id')
    if flags & 0x000F == 3:
        return []
    if flags & 0x000F:
        raise ValueError('rcode')
    offset = 12
    for index in range(questions):
        offset = dns_name(packet, offset)[1] + 4
    found = []
    for index in range(answers):
        offset = dns_name(packet, offset)[1]
        kind, klass, ttl, length = struct.unpack('!HHIH', packet[offset:offset + 10])
        offset += 10
        data, start = packet[offset:offset + length], offset
        offset += length
        if kind != qtype:
            continue
        if kind == 1 and length == 4:
            found.append(socket.inet_ntoa(data))
        elif kind == 12:
            found.append(dns_name(packet, start)[0])
        elif kind == 15:
            found.append(dns_name(packet, start + 2)[0])
        elif kind == 16:
            parts, position = [], 0
            while position < len(data):
                parts.append(data[position + 1:position + 1 + data[position]].decode('utf-8', 'replace'))
                position += 1 + data[position]
            found.append(''.join(parts))
    return found[:20]

class Mail(System):
    def __init__(self, login, *args, **kwargs):
        super().__init__(login, *args, **kwargs)
        self.postfix_values = None
        self.dns_port = 53

    def read_text(self, path, limit=1 << 20):
        try:
            with open(self.path(path), 'rb') as handle:
                return handle.read(limit).decode('utf-8', 'replace')
        except OSError:
            return ''

    def postconf(self, *arguments):
        return [self.need('postconf'), '-c', self.path(POSTFIX_DIR)] + list(arguments)

    def postfix_settings(self):
        if self.postfix_values is None:
            output = self.working(self.postconf('-n'), timeout=30)[1]
            self.postfix_values = dict(line.split(' = ', 1) for line in output.splitlines() if ' = ' in line)
        return self.postfix_values

    def postfix_value(self, name):
        settings = self.postfix_settings()
        if name in settings:
            return settings[name]
        return self.working(self.postconf('-h', name), timeout=30)[1].strip()

    def services(self):
        output = self.working(self.postconf('-M'), timeout=30)[1]
        return {' '.join(line.split()[:2]) for line in output.splitlines() if line.strip() and not line[0].isspace()}

    def dovecot_version(self):
        if not self.tool('dovecot'):
            return ''
        return self.text([self.tool('dovecot'), '--version'])[1].split(' ')[0].strip()

    def running(self, name):
        if name == 'opendkim':
            return bool(self.processes('opendkim'))
        if name == 'postfix':
            queue = self.postfix_value('queue_directory') if self.tool('postconf') else '/var/spool/postfix'
            pid_file = os.path.join(queue, 'pid', 'master.pid')
        else:
            pid_file = 'run/dovecot/master.pid'
        try:
            pid = int(self.read_text(pid_file, 64).split()[0])
            os.kill(pid, 0)
            return True
        except (OSError, ValueError, IndexError):
            return False

    def processes(self, name):
        found = []
        for entry in os.listdir(self.path('proc')) if os.path.isdir(self.path('proc')) else []:
            if entry.isdigit() and self.read_text('proc/%s/comm' % entry, 64).strip() == name:
                found.append(int(entry))
        return found

    def build_options(self):
        if not self.tool('dovecot'):
            return ''
        return self.text([self.tool('dovecot'), '--build-options'])[1]

    def load(self):
        try:
            with open(self.path(STATE_FILE), encoding='utf-8') as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            fail('The mail settings of Nito on this server cannot be read.', 'uncertain', STATE_FILE)
        if not isinstance(data, dict) or data.get('version') != 1:
            fail('The mail settings of Nito on this server cannot be read.', 'uncertain', STATE_FILE)
        data.setdefault('dkim', False)
        data.setdefault('dkimKeys', {})
        dovecot = dict(DOVECOT_DEFAULTS, tls=data.get('tls', '1.2'))
        dovecot.update(data.get('dovecot') if isinstance(data.get('dovecot'), dict) else {})
        data['dovecot'] = dovecot
        return data

    def foreign(self):
        settings = self.postfix_settings()
        reasons = [name for name in FOREIGN_POSTFIX if settings.get(name, '').strip() and not self.unused_setting(name, settings)]
        services = self.services()
        reasons += [name.replace(' ', '/') for name in ('submission inet', 'submissions inet', 'smtps inet', '587 inet', '465 inet') if name in services]
        auth = self.read_text(DOVECOT_DIR + '/conf.d/10-auth.conf')
        includes = re.findall(r'(?m)^\s*!include(?:_try)?\s+(\S+)', auth)
        reasons += ['dovecot ' + name for name in includes if name != 'auth-system.conf.ext']
        main = DOVECOT_DIR + '/dovecot.conf'
        if os.path.exists(self.path(main)) and not re.search(r'(?m)^\s*!include(?:_try)?\s+conf\.d/\*\.conf\s*$', self.read_text(main)):
            reasons.append('dovecot conf.d')
        if any(os.path.exists(self.path(name)) for name in (USERS_FILE, DENY_FILE, DOVECOT_FILE)):
            reasons.append('dovecot nito')
        return reasons

    def unused_setting(self, name, settings):
        if name in ('smtpd_sasl_type', 'smtpd_sasl_path'):
            return settings.get('smtpd_sasl_auth_enable', 'no').strip().lower() != 'yes'
        value = settings.get(name, '').strip()
        words = [word for word in re.split(r'[\s,]+', value) if word]
        own = {'$mydestination', '$myhostname', '$virtual_alias_maps', '$virtual_alias_domains', '$transport_maps', '$relay_domains'}
        for word in words:
            if word in own:
                continue
            match = re.fullmatch(r'(?:hash|btree|lmdb|cdb|dbm|texthash|regexp|pcre):(/[A-Za-z0-9._/-]{1,200})', word)
            if not match:
                return False
            try:
                with open(self.path(match.group(1).lstrip('/')), encoding='utf-8', errors='replace') as handle:
                    if any(line.strip() and not line.lstrip().startswith('#') for line in handle.read(1 << 20).splitlines()):
                        return False
            except FileNotFoundError:
                if any(os.path.exists(self.path(match.group(1).lstrip('/') + suffix)) for suffix in ('.db', '.lmdb', '.cdb', '.dir')):
                    return False
                continue
            except OSError:
                return False
        return True

    def certificates(self):
        found = [dict({'id': 'self', 'name': ''}, **self.certificate_details(TLS_DIR + '/cert.pem'))]
        if os.path.isfile(self.path(OWN_CERT)) and os.path.isfile(self.path(OWN_KEY)):
            found.append(dict({'id': 'own', 'name': ''}, **self.certificate_details(OWN_CERT)))
        folder = self.path(LETSENCRYPT + '/live')
        try:
            names = sorted(os.listdir(folder))[:200]
        except OSError:
            names = []
        for name in names:
            if CERT_NAME.fullmatch(name) and all(os.path.isfile(os.path.join(folder, name, part)) for part in ('fullchain.pem', 'privkey.pem')):
                found.append(dict({'id': 'le:' + name, 'name': name}, **(self.certificate_details(LETSENCRYPT + '/live/' + name + '/cert.pem')
                                                                          if len(found) < 40 else {})))
        return found

    def certificate_details(self, path):
        openssl = self.tool('openssl')
        if not openssl or not os.path.isfile(self.path(path)):
            return {'names': [], 'issuer': '', 'expires': ''}
        code, output, error = self.text([openssl, 'x509', '-in', self.path(path), '-noout', '-enddate', '-issuer', '-subject',
                                         '-nameopt', 'sep_multiline,utf8', '-ext', 'subjectAltName'], 30)
        names, issuer, subject, expires, block = [], '', '', '', ''
        expires_at = None
        for line in output.splitlines():
            stripped = line.strip()
            if line.startswith('notAfter='):
                with contextlib.suppress(ValueError):
                    stamp = datetime.datetime.strptime(' '.join(line[9:].split()), '%b %d %H:%M:%S %Y GMT')
                    expires_at = int(stamp.replace(tzinfo=datetime.timezone.utc).timestamp())
                    expires = stamp.date().isoformat()
            elif line.startswith(('issuer=', 'subject=')):
                block = line.split('=', 1)[0]
            elif stripped.startswith(('CN=', 'O=')) and block in ('issuer', 'subject'):
                value = stripped.split('=', 1)[1][:200]
                if block == 'issuer' and (stripped.startswith('CN=') or not issuer):
                    issuer = value
                if block == 'subject' and stripped.startswith('CN='):
                    subject = value
            elif 'DNS:' in stripped:
                names += [item.strip()[4:] for item in stripped.split(',') if item.strip().startswith('DNS:')][:20]
        if not names and subject:
            names = [subject]
        return {'names': [name for name in names if len(name) <= 253][:20], 'issuer': issuer, 'expires': expires, 'expiresAt': expires_at}

    def install_plan(self, table=PACKAGES):
        try:
            manager, tool = self.package_manager()
        except Error:
            return None
        key = 'dnf' if manager in ('dnf', 'yum', 'microdnf') else manager
        if key not in table:
            return None
        packages = list(table[key])
        if manager == 'apt':
            wait = ['-o', 'DPkg::Lock::Timeout=600'] if self.waits(manager, tool) else []
            command = [tool, '-y', '--no-remove'] + wait + ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold',
                                                           'install'] + packages
        elif manager == 'zypper':
            command = [tool, '--non-interactive', 'install'] + packages
        elif manager == 'pacman':
            command = [tool, '-S', '--noconfirm', '--needed'] + packages
        elif manager == 'apk':
            command = [tool, '--wait', '3600', 'add'] + packages
        elif manager == 'xbps':
            command = [tool, '-S', '-y'] + packages
        elif manager == 'emerge':
            command = [tool, '--quiet-build=y', '--noreplace'] + packages
        else:
            command = [tool, '-y', 'install'] + packages
        return {'manager': manager, 'packages': packages, 'command': command}

    def usage(self, data):
        used = {}
        if not self.tool('doveadm') or not self.running('dovecot'):
            return used
        code, output, error = self.text([self.tool('doveadm'), '-f', 'tab', 'quota', 'get', '-A'], 30)
        if code != 0:
            return used
        for line in output.splitlines()[1:]:
            parts = line.split('\t')
            if len(parts) >= 5 and parts[2] == 'STORAGE' and parts[3].isdigit() and parts[0] in data['mailboxes']:
                used[parts[0]] = int(parts[3]) * 1024
        return used

    def firewall(self):
        try:
            kind, active = self.firewall_kind()
        except (Error, OSError):
            return {'kind': 'none', 'active': False}
        return {'kind': kind, 'active': bool(active)}

    def mail_state(self, request=None):
        job = self.job(request)
        busy = bool(job and job['running'])
        postfix = not busy and bool(self.tool('postconf') and self.tool('postfix'))
        dovecot = not busy and bool(self.tool('dovecot') and self.tool('doveconf'))
        task = self.read_text(os.path.join(JOB_DIRECTORY, 'task'), 200).strip()
        plan = None if busy or (postfix and dovecot) else self.install_plan()
        data = self.load() if postfix and dovecot else None
        reasons = self.foreign() if postfix and dovecot and data is None else []
        state = {'ok': True, 'postfix': postfix, 'dovecot': dovecot, 'managed': data is not None, 'foreign': reasons[:8],
                 'postfixVersion': self.postfix_value('mail_version') if postfix else '',
                 'dovecotVersion': self.dovecot_version() if dovecot else '',
                 'installable': plan['packages'] if plan else [], 'manager': plan['manager'] if plan else '',
                 'job': dict(job, task=task) if job else None, 'certificates': self.certificates() if postfix else [],
                 'firewall': self.firewall()}
        state['postfixRunning'] = postfix and self.running('postfix')
        state['dovecotRunning'] = dovecot and self.running('dovecot')
        state['opendkim'] = not busy and bool(self.tool('opendkim'))
        dkim_plan = None if busy or state['opendkim'] or not (plan or (postfix and dovecot)) else self.install_plan(DKIM_PACKAGES)
        state['dkimInstallable'] = dkim_plan['packages'] if dkim_plan and (not plan or plan['manager'] == dkim_plan['manager']) else []
        state['opendkimRunning'] = state['opendkim'] and self.running('opendkim')
        state['certbot'] = not busy and bool(self.certbot_tool())
        certbot_plan = None if state['certbot'] or busy or not postfix else self.install_plan(CERTBOT_PACKAGES)
        state['certbotInstallable'] = certbot_plan['packages'] if certbot_plan else []
        state['rev2Available'] = dovecot and version_tuple(state['dovecotVersion']) >= (2, 4, 2) and 'experimental-imap4rev2' in self.build_options()
        state['serverAddress'] = self.login.get('server', '') if isinstance(self.login.get('server', ''), str) else ''
        if data is not None:
            settings = {name: data[name] for name in ('hostname', 'maxSize', 'certificate', 'tls', 'dkim')}
            settings['ports'] = dict(data['ports'])
            used = self.usage(data)
            boxes = [{'address': address, 'quota': item['quota'], 'disabled': item['disabled'], 'used': used.get(address, -1)}
                     for address, item in sorted(data['mailboxes'].items())]
            domains = [{'name': name, 'mailboxes': sum(1 for box in boxes if box['address'].endswith('@' + name))} for name in data['domains']]
            dovecot_settings = dict(data['dovecot'])
            state['dkimRecords'] = {name: 'v=DKIM1; k=rsa; p=' + key for name, key in data['dkimKeys'].items() if name in data['domains']}
            wanted = request.get('dns') if isinstance(request, dict) and request.get('op') == 'inspect' else None
            if (isinstance(wanted, list) and len(wanted) <= 20 and all(isinstance(name, str) and name in data['domains'] for name in wanted)
                    and len(set(wanted)) == len(wanted)):
                deadline = time.monotonic() + 25
                state['dnsServer'] = self.server_dns(data, deadline)
                state['dnsAll'] = {name: self.dns_report(data, name, deadline) for name in wanted}
        else:
            hostname = self.postfix_value('myhostname') if postfix else ''
            settings = {'hostname': hostname if DOMAIN.fullmatch(hostname) else '', 'maxSize': 25, 'certificate': 'self', 'tls': '1.2',
                        'ports': {'smtp': True, 'submission': True, 'submissions': False}, 'dkim': False}
            boxes, domains, dovecot_settings = [], [], dict(DOVECOT_DEFAULTS)
            state['dkimRecords'] = {}
        state.update(settings=settings, domains=domains, mailboxes=boxes, dovecotSettings=dovecot_settings)
        stable = [dict(box, used=0) for box in boxes]
        if postfix:
            state['queue'] = self.mail_queue()
            if self.port25_suspect(state['queue']):
                state['port25'] = self.port25_state(state['queue'])
        return self.sealed(state, postfix, dovecot, state['managed'], state['foreign'], state['postfixVersion'], state['dovecotVersion'],
                           settings, domains, stable, state['certificates'], state['installable'], bool(job and job['running']),
                           state['opendkim'], state['dkimInstallable'], dovecot_settings, state['dkimRecords'], state['rev2Available'],
                           state['certbot'], state['certbotInstallable'])

    def handle_mail(self, request):
        os.makedirs(self.path('run'), exist_ok=True)
        with open(self.path('run/nito-mail.lock'), 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fail('A task is still running on this server. Wait until it is done.', 'refused')
            before = self.mail_state(request)
            if request['op'] == 'inspect':
                return before
            action = request.get('action')
            if not isinstance(action, dict) or not isinstance(action.get('kind'), str):
                fail('The server management request is invalid.')
            if request.get('snapshot') != before['snapshot']:
                fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
            if before['job'] and before['job']['running']:
                fail('A task is still running on this server. Wait until it is done.', 'refused')
            result = getattr(self, 'mail_' + action['kind'], None) if action['kind'] in (
                'install', 'server', 'mailbox', 'edit', 'password', 'disable', 'enable', 'delete', 'restart', 'testmail', 'dovecot', 'newkey',
                'testlogin', 'uninstall', 'letsencrypt', 'removecertificate', 'removedomain', 'clearqueue', 'queueretry',
                'queuedelete') else None
            if result is None:
                fail('The server management request is invalid.')
            self.postfix_values = None
            extra = result(action, before) or {}
            self.postfix_values = None
            state = self.mail_state(request)
            state.update(extra)
            return state

    def managed(self, before):
        if not before['managed']:
            fail('Mail is not set up by Nito on this server.', 'refused')
        return self.load()

    def mail_install(self, action, before):
        component = action.get('component', 'mail')
        if component == 'certbot':
            plan = self.install_plan(CERTBOT_PACKAGES)
            if self.certbot_tool() or not plan or plan['packages'] != before['certbotInstallable']:
                fail('The server management request is invalid.')
        elif component == 'opendkim':
            plan = self.install_plan(DKIM_PACKAGES)
            if before['opendkim'] or not (before['postfix'] and before['dovecot']):
                fail('The server management request is invalid.')
            if not plan or plan['packages'] != before['dkimInstallable']:
                fail('Nito cannot install OpenDKIM on this server.', 'unsupported')
        else:
            plan = self.install_plan()
            if component != 'mail' or (before['postfix'] and before['dovecot']):
                fail('The server management request is invalid.')
            if not plan or plan['manager'] != before['manager'] or plan['packages'] != before['installable']:
                fail('Nito cannot install Postfix and Dovecot on this server.', 'unsupported')
        holder, busy = self.holder(plan['manager']), self.manager_busy(plan['manager'])
        if busy and not holder and not self.waits(plan['manager'], plan['command'][0]):
            fail('The package manager is busy on this server. Try again later.', 'refused', busy)
        folder = self.job_folder(True)
        task = os.path.join(folder, 'task')
        if os.path.exists(task):
            os.unlink(task)
        job = {'command': plan['command'], 'root': self.root_recipient()}
        dkim = self.install_plan(DKIM_PACKAGES) if component == 'mail' and not before['opendkim'] else None
        if dkim and dkim['manager'] == plan['manager'] and dkim['packages'] == before['dkimInstallable']:
            job['extra'] = dkim['command']
        self.package_job(plan['manager'], 'package', self.runner('install_job', json.dumps(job)))
        with open(task, 'w', encoding='utf-8') as handle:
            handle.write((component if component in ('opendkim', 'certbot') else 'install') + '\n')

    def runner(self, method, argument):
        packed = base64.b64encode(zlib.compress(source_code().encode())).decode('ascii')
        code = ("import base64,zlib,sys;s=zlib.decompress(base64.b64decode('" + packed + "')).decode();"
                "g={'__name__':'nito_mail_job','__nito_source__':s};exec(compile(s,'<nito>','exec'),g);"
                "sys.exit(g['Mail']({})." + method + "(sys.argv[1]))")
        return [self.trusted(sys.executable), '-I', '-c', code, argument]

    def root_recipient(self):
        if self.login.get('uid') and USER_NAME.fullmatch(str(self.login.get('user', ''))):
            return self.login['user']
        for entry in sorted(pwd.getpwall(), key=lambda item: item.pw_uid):
            if 1000 <= entry.pw_uid < 60000 and USER_NAME.fullmatch(entry.pw_name) and not entry.pw_shell.endswith(('nologin', 'false')):
                return entry.pw_name
        return ''

    def install_job(self, argument):
        task = json.loads(argument)
        command, root = (task['command'], task.get('root', '')) if isinstance(task, dict) else (task, '')
        extra = task.get('extra') if isinstance(task, dict) else None
        sys.stdout.flush()
        if os.path.basename(command[0]) == 'apt-get':
            selections = self.tool('debconf-set-selections')
            if selections:
                answers = 'postfix postfix/main_mailer_type select Internet Site\n'
                if USER_NAME.fullmatch(root or ''):
                    answers += 'postfix postfix/root_address string ' + root + '\n'
                self.run([selections], answers.encode(), 30)
            if subprocess.call([command[0], '-o', 'APT::Update::Error-Mode=any', 'update'], stdin=subprocess.DEVNULL):
                return 1
        if subprocess.call(command, stdin=subprocess.DEVNULL) != 0:
            return 1
        if extra:
            sys.stdout.flush()
            if subprocess.call(extra, stdin=subprocess.DEVNULL) != 0:
                print('OpenDKIM is not available here; mail works without a DKIM signature.')
        print('Done')
        sys.stdout.flush()
        return 0

    def mail_server(self, action, before):
        if not before['postfix'] or not before['dovecot']:
            fail('Install Postfix and Dovecot first.', 'refused')
        if not before['managed'] and before['foreign']:
            fail('Postfix or Dovecot is already set up outside Nito. Nito does not change it.', 'refused', ', '.join(before['foreign']))
        data = self.load() or {'version': 1, 'mailboxes': {}, 'domains': [], 'dkim': False, 'dkimKeys': {}, 'dovecot': dict(DOVECOT_DEFAULTS)}
        hostname, size, certificate, tls, ports = (action.get(name) for name in ('hostname', 'maxSize', 'certificate', 'tls', 'ports'))
        domains, dkim = action.get('domains'), action.get('dkim', data.get('dkim', False))
        upload = action.get('upload')
        if (not isinstance(hostname, str) or not DOMAIN.fullmatch(hostname) or size not in SIZES or tls not in ('1.2', '1.3')
                or (certificate not in [item['id'] for item in before['certificates']] and not (certificate == 'own' and upload is not None))
                or (upload is not None and certificate != 'own') or not isinstance(ports, dict)
                or set(ports) != {name for name, port in PORTS} or any(not isinstance(value, bool) for value in ports.values())
                or not isinstance(domains, list) or len(domains) > MAX_DOMAINS or not isinstance(dkim, bool)
                or any(not isinstance(name, str) or not DOMAIN.fullmatch(name) for name in domains) or len(set(domains)) != len(domains)):
            fail('The server management request is invalid.', 'invalid')
        if hostname in domains or 'localhost' in domains:
            fail('A mail domain cannot be the mail server name itself.', 'invalid')
        used = {address.split('@')[1] for address in data['mailboxes']}
        if used - set(domains):
            fail('Remove the mailboxes of a domain before the domain itself.', 'refused', ', '.join(sorted(used - set(domains))))
        if dkim and not before['opendkim']:
            fail('Install OpenDKIM first.', 'refused')
        self.upload = self.checked_upload(upload) if upload is not None else None
        opened = self.wanted_ports(data) if before['managed'] else []
        data.update(hostname=hostname, maxSize=size, certificate=certificate, tls=tls, ports=dict(ports), domains=sorted(domains), dkim=dkim)
        self.apply_all(data, not before['managed'])
        removed = [name for name in (item['name'] for item in before['domains']) if name not in domains]
        for name in removed:
            self.remove_empty(VMAIL + '/' + name)
            if os.path.exists(self.path(DKIM_DIR + '/' + name + '.private')):
                os.unlink(self.path(DKIM_DIR + '/' + name + '.private'))
        return self.firewall_ports(opened, data)

    def wanted_ports(self, data):
        imap = [port for name, port in (('imaps', 993), ('imap', 143)) if data['dovecot'][name]]
        return [port for name, port in PORTS if data['ports'][name]] + imap

    def apply_all(self, data, first):
        dovecot = version_tuple(self.dovecot_version())
        if dovecot < (2, 3):
            fail('Dovecot 2.3 or newer is needed.', 'unsupported', self.dovecot_version())
        config = self.opendkim_config()
        files = [POSTFIX_DIR + '/main.cf', POSTFIX_DIR + '/master.cf', DOVECOT_DIR + '/conf.d/10-auth.conf', DOVECOT_DIR + '/dovecot.conf',
                 DOVECOT_FILE, USERS_FILE, DENY_FILE, MAPS_DIR + '/domains', MAPS_DIR + '/mailboxes', MAPS_DIR + '/senders', STATE_FILE, RENEW_HOOK,
                 TLS_DIR + '/cert.pem', TLS_DIR + '/key.pem', OWN_CERT, OWN_KEY, WARN_SCRIPT, DKIM_DIR + '/keytable', DKIM_DIR + '/signingtable']
        files += [DKIM_DIR + '/' + name + '.private' for name in data['domains']] + ([config] if config else [])
        names = ('dovecot', 'postfix', 'opendkim')
        running = {name: self.running(name) for name in names}
        saved = self.keep(files)
        if first:
            os.makedirs(self.path(BACKUP_DIR), mode=0o700, exist_ok=True)
            for name in files[:4]:
                target = self.path(BACKUP_DIR + '/' + name.replace('/', '_'))
                if saved[name] is not None and not os.path.exists(target):
                    self.write(BACKUP_DIR + '/' + name.replace('/', '_'), saved[name][0], 0o600)
        try:
            account = self.vmail()
            cert, key = self.certificate_files(data)
            self.write_maps(data)
            self.write_users(data, account, dovecot)
            self.configure_postfix(data, cert, key)
            self.configure_dovecot(data, account, dovecot, cert, key)
            self.configure_opendkim(data, config, saved)
            self.renew_hook(data)
            code, output, error = self.text([self.need('postfix'), '-c', self.path(POSTFIX_DIR), 'check'], 60)
            if code != 0 or 'fatal:' in error:
                fail('Postfix did not accept the new settings.', 'refused', printable(error or output, 1500))
            code, output, error = self.text([self.need('doveconf'), '-c', self.path(DOVECOT_DIR + '/dovecot.conf'), '-n'], 60)
            if code != 0:
                fail('Dovecot did not accept the new settings.', 'refused', printable(error or output, 1500))
            self.write(STATE_FILE, (json.dumps(data, indent=1, sort_keys=True) + '\n').encode(), 0o600)
            if first and self.tool('newaliases'):
                self.text([self.tool('newaliases')], 60)
            if data['dkim']:
                self.service('opendkim', 'restart' if running['opendkim'] else 'start', True)
            for name in ('dovecot', 'postfix'):
                self.service(name, 'reload' if running[name] else 'start', first)
        except BaseException:
            self.restore(saved)
            for name in names:
                try:
                    if running[name] or self.running(name):
                        self.service(name, 'restart' if running[name] else 'stop')
                except (Error, OSError):
                    pass
            raise

    def keep(self, files):
        saved = {}
        for name in files:
            try:
                with open(self.path(name), 'rb') as handle:
                    saved[name] = (handle.read(), os.stat(self.path(name)))
            except FileNotFoundError:
                saved[name] = None
        return saved

    def restore(self, saved):
        for name, value in saved.items():
            if value is None:
                try:
                    os.unlink(self.path(name))
                except OSError:
                    pass
            else:
                self.write(name, value[0], stat.S_IMODE(value[1].st_mode), value[1].st_uid, value[1].st_gid)

    def ipv6(self):
        try:
            with open(self.path('proc/net/if_inet6'), encoding='ascii', errors='replace') as handle:
                return bool(handle.read(4096).strip())
        except OSError:
            return False

    def write(self, name, content, mode, uid=0, gid=0):
        path = self.path(name)
        folder = os.path.dirname(path)
        os.makedirs(folder, mode=0o755, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=folder, prefix='.nito-')
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, mode)
            if self.owner == 0 and os.geteuid() == 0:
                os.chown(temporary, uid, gid)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def vmail(self):
        try:
            entry = pwd.getpwnam('vmail')
        except KeyError:
            shell = next((name for name in ('/usr/sbin/nologin', '/sbin/nologin', '/usr/bin/nologin', '/bin/false') if os.path.exists(name)),
                         '/bin/false')
            if self.tool('useradd'):
                self.changed([self.tool('useradd'), '--system', '--user-group', '--home-dir', '/var/vmail', '--no-create-home',
                              '--shell', shell, 'vmail'])
            elif self.tool('adduser') and self.tool('addgroup'):
                self.changed([self.tool('addgroup'), '-S', 'vmail'])
                self.changed([self.tool('adduser'), '-S', '-D', '-H', '-h', '/var/vmail', '-s', shell, '-G', 'vmail', 'vmail'])
            else:
                fail('A required server program is unavailable.', 'unsupported', 'useradd')
            entry = pwd.getpwnam('vmail')
        if entry.pw_uid == 0 or entry.pw_gid == 0:
            fail('The server operation could not be completed safely.', 'uncertain', 'vmail')
        folder = self.path(VMAIL)
        if not os.path.isdir(folder):
            os.makedirs(folder, mode=0o700)
        if os.path.islink(folder) or os.stat(folder).st_uid not in (entry.pw_uid, 0):
            fail('The server operation could not be completed safely.', 'uncertain', '/var/vmail')
        os.chown(folder, entry.pw_uid, entry.pw_gid)
        os.chmod(folder, 0o700)
        self.selinux_labels()
        return entry

    def selinux_labels(self):
        if not os.path.exists(self.path('sys/fs/selinux/enforce')):
            return
        semanage, restorecon, chcon = self.tool('semanage'), self.tool('restorecon'), self.tool('chcon')
        for pattern, folder, label in (('/var/vmail(/.*)?', '/' + VMAIL, 'mail_spool_t'), ('/' + re.escape(WARN_SCRIPT), '/' + WARN_SCRIPT, 'bin_t')):
            if semanage and restorecon:
                if self.text([semanage, 'fcontext', '-a', '-t', label, pattern], 120)[0] != 0:
                    self.text([semanage, 'fcontext', '-m', '-t', label, pattern], 120)
                if os.path.exists(self.path(folder)):
                    self.text([restorecon, '-R', folder], 120)
            elif chcon and os.path.exists(self.path(folder)):
                self.text([chcon, '-R', '-t', label, folder], 120)

    def certificate_files(self, data):
        if data['certificate'].startswith('le:'):
            base = '/' + LETSENCRYPT + '/live/' + data['certificate'][3:]
            return base + '/fullchain.pem', base + '/privkey.pem'
        if data['certificate'] == 'own':
            if getattr(self, 'upload', None):
                os.makedirs(self.path(TLS_DIR), mode=0o700, exist_ok=True)
                self.write(OWN_KEY, self.upload[1], 0o600)
                self.write(OWN_CERT, self.upload[0], 0o644)
            return '/' + OWN_CERT, '/' + OWN_KEY
        cert, key = '/' + TLS_DIR + '/cert.pem', '/' + TLS_DIR + '/key.pem'
        if data.get('selfSigned') != data['hostname'] or not os.path.exists(self.path(cert)) or not os.path.exists(self.path(key)):
            os.makedirs(self.path(TLS_DIR), mode=0o700, exist_ok=True)
            name = data['hostname']
            self.changed([self.need('openssl'), 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '3650', '-subj', '/CN=' + name,
                          '-addext', 'subjectAltName=DNS:' + name, '-keyout', self.path(key), '-out', self.path(cert)], 120)
            os.chmod(self.path(key), 0o600)
            os.chmod(self.path(cert), 0o644)
            data['selfSigned'] = name
        return cert, key

    def write_maps(self, data):
        domains = ''.join('%s OK\n' % name for name in data['domains'])
        boxes = ''.join('%s OK\n' % address for address in sorted(data['mailboxes']))
        senders = ''.join('%s %s\n' % (address, address) for address in sorted(data['mailboxes']))
        for name, text in (('domains', domains), ('mailboxes', boxes), ('senders', senders)):
            self.write(MAPS_DIR + '/' + name, (MARK + '\n' + text).encode(), 0o644)

    def write_users(self, data, account, dovecot):
        lines = [MARK]
        for address, item in sorted(data['mailboxes'].items()):
            local, domain = address.split('@')
            fields = []
            if item['quota']:
                fields.append(('userdb_quota_storage_size=%dG' if dovecot >= (2, 4) else 'userdb_quota_rule=*:storage=%dG') % item['quota'])
            lines.append('%s:{SHA512-CRYPT}%s:%d:%d::/var/vmail/%s/%s::%s' % (address, item['hash'], account.pw_uid, account.pw_gid,
                                                                             domain, local, ' '.join(fields)))
        try:
            group = grp.getgrnam(self.internal_user()).gr_gid
        except KeyError:
            group = 0
        denied = [MARK] + [address for address, item in sorted(data['mailboxes'].items()) if item['disabled']]
        for name, text in ((USERS_FILE, lines), (DENY_FILE, denied)):
            try:
                old = os.stat(self.path(name)).st_mtime
            except OSError:
                old = 0
            self.write(name, ('\n'.join(text) + '\n').encode(), 0o640, 0, group)
            if int(os.stat(self.path(name)).st_mtime) <= int(old):
                os.utime(self.path(name), (time.time(), int(old) + 1))

    def internal_user(self):
        code, output, error = self.text([self.need('doveconf'), '-c', self.path(DOVECOT_DIR + '/dovecot.conf'), '-h', 'default_internal_user'])
        name = output.strip() if code == 0 else ''
        return name if re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', name) else 'dovecot'

    def configure_postfix(self, data, cert, key):
        modern = version_tuple(self.postfix_value('mail_version')) >= (3, 6)
        protocols = ('>=TLSv1.3' if data['tls'] == '1.3' else '>=TLSv1.2') if modern else (
            '!SSLv2, !SSLv3, !TLSv1, !TLSv1.1' + (', !TLSv1.2' if data['tls'] == '1.3' else ''))
        maps = '/' + MAPS_DIR
        settings = {
            'myhostname': data['hostname'], 'mydestination': '$myhostname, localhost', 'inet_interfaces': 'all',
            'mynetworks': '127.0.0.0/8 [::1]/128', 'virtual_mailbox_domains': 'texthash:' + maps + '/domains',
            'virtual_mailbox_maps': 'texthash:' + maps + '/mailboxes', 'virtual_transport': 'lmtp:unix:private/dovecot-lmtp',
            'smtpd_sasl_type': 'dovecot', 'smtpd_sasl_path': 'private/auth', 'smtpd_sasl_auth_enable': 'no',
            'smtpd_sender_login_maps': 'texthash:' + maps + '/senders',
            'smtpd_relay_restrictions': 'permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination',
            'smtpd_tls_cert_file': cert, 'smtpd_tls_key_file': key, 'smtpd_tls_security_level': 'may', 'smtpd_tls_auth_only': 'yes',
            'smtp_tls_security_level': 'may', 'smtpd_tls_protocols': protocols, 'smtpd_tls_mandatory_protocols': protocols,
            'message_size_limit': str(data['maxSize'] * 1024 * 1024), 'mailbox_size_limit': '0', 'disable_vrfy_command': 'yes',
            'smtpd_helo_required': 'yes'}
        self.changed(self.postconf('-e', *['%s=%s' % item for item in settings.items()]))
        services = self.services()
        if data['ports']['smtp'] and 'smtp inet' not in services:
            self.changed(self.postconf('-M', 'smtp/inet=smtp inet n - - - - smtpd'))
        elif not data['ports']['smtp'] and 'smtp inet' in services:
            self.changed(self.postconf('-M#', 'smtp/inet'))
        for name, port, wrapper in (('submission', 587, 'no'), ('submissions', 465, 'yes')):
            service = '%d/inet' % port
            if not data['ports'][name]:
                if '%d inet' % port in services:
                    self.changed(self.postconf('-MX', service))
                continue
            self.changed(self.postconf('-M', '%s=%d inet n - - - - smtpd' % (service, port)))
            self.changed(self.postconf('-P', *[service + '/' + item for item in (
                'syslog_name=postfix/' + name, 'smtpd_tls_security_level=encrypt', 'smtpd_tls_wrappermode=' + wrapper,
                'smtpd_sasl_auth_enable=yes', 'smtpd_tls_auth_only=yes', 'smtpd_client_restrictions=permit_sasl_authenticated,reject',
                'smtpd_sender_restrictions=reject_sender_login_mismatch', 'smtpd_relay_restrictions=permit_sasl_authenticated,reject')]))

    def configure_dovecot(self, data, account, dovecot, cert, key):
        queue = self.postfix_value('queue_directory')
        if not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}', queue):
            fail('The server operation could not be completed safely.', 'uncertain', queue)
        main = DOVECOT_DIR + '/dovecot.conf'
        if not os.path.exists(self.path(main)):
            head = 'dovecot_config_version = 2.4.0\ndovecot_storage_version = 2.4.0\n' if dovecot >= (2, 4) else ''
            self.write(main, (MARK + '\n' + head + '!include_try conf.d/*.conf\n').encode(), 0o644)
        auth = self.read_text(DOVECOT_DIR + '/conf.d/10-auth.conf')
        changed = re.sub(r'(?m)^(\s*)(!include auth-system\.conf\.ext\s*)$', r'\1#\2', auth)
        if changed != auth:
            self.write(DOVECOT_DIR + '/conf.d/10-auth.conf', changed.encode(), 0o644)
        settings = data['dovecot']
        internal = self.internal_user()
        common = ['protocols = imap lmtp', 'auth_mechanisms = plain login', 'first_valid_uid = %d' % account.pw_uid,
                  'last_valid_uid = %d' % account.pw_uid, 'listen = ' + ('*, ::' if self.ipv6() else '*'),
                  'mailbox_list_index = yes', 'ssl = required',
                  'ssl_min_protocol = %s' % ('TLSv1.3' if settings['tls'] == '1.3' else 'TLSv1.2')]
        warning = []
        if settings['warn']:
            self.write(WARN_SCRIPT, self.warning_script().encode(), 0o755)
            self.selinux_labels()
            warning = ['service quota-warning {', '  executable = script /' + WARN_SCRIPT, '  user = ' + internal,
                       '  unix_listener quota-warning {', '    user = %s' % account.pw_name, '  }', '}']
        if dovecot >= (2, 4):
            lines = common + ['auth_allow_cleartext = no',
                              'protocol lmtp {', '  auth_username_format = %{user|lower}', '}',
                              'passdb nito-deny {', '  driver = passwd-file', '  deny = yes', '  passwd_file_path = /' + DENY_FILE, '}',
                              'passdb passwd-file {', '  passwd_file_path = /' + USERS_FILE, '}',
                              'userdb passwd-file {', '  passwd_file_path = /' + USERS_FILE, '}',
                              'mail_driver = maildir', 'mail_home = /var/vmail/%{user|domain}/%{user|username}',
                              'mail_path = %{home}/Maildir', 'mail_inbox_path =',
                              'ssl_server_cert_file = ' + cert, 'ssl_server_key_file = ' + key,
                              'mail_plugins {', '  quota = yes', '}', 'protocol imap {', '  mail_plugins {', '    imap_quota = yes', '  }', '}',
                              'quota "User quota" {', '  driver = count']
            if settings['warn']:
                lines += ['  warning warn-90 {', '    quota_storage_percentage = 90', '    execute quota-warning {',
                          '      args = 90 %{user}', '    }', '  }']
            lines += ['}'] + (['imap4rev2_enabled = yes'] if settings['rev2'] else [])
        else:
            lines = common + ['disable_plaintext_auth = yes', 'auth_username_format = %Lu',
                              'protocol lmtp {', '  auth_username_format = %Lu', '}',
                              'passdb {', '  driver = passwd-file', '  deny = yes', '  args = /' + DENY_FILE, '}',
                              'passdb {', '  driver = passwd-file', '  args = scheme=SHA512-CRYPT /' + USERS_FILE, '}',
                              'userdb {', '  driver = passwd-file', '  args = /' + USERS_FILE, '}',
                              'mail_home = /var/vmail/%d/%n', 'mail_location = maildir:~/Maildir',
                              'ssl_cert = <' + cert, 'ssl_key = <' + key,
                              'mail_plugins = $mail_plugins quota', 'protocol imap {', '  mail_plugins = $mail_plugins imap_quota', '}',
                              'plugin {', '  quota = count:User quota', '  quota_vsizes = yes']
            lines += (['  quota_warning = storage=90%% quota-warning 90 %u'] if settings['warn'] else []) + ['}']
        lines += warning + ['service imap-login {', '  inet_listener imap {', '    port = %d' % (143 if settings['imap'] else 0), '  }',
                            '  inet_listener imaps {', '    port = %d' % (993 if settings['imaps'] else 0), '    ssl = yes', '  }', '}',
                  'service auth {', '  unix_listener %s/private/auth {' % queue, '    mode = 0660', '    user = postfix',
                  '    group = postfix', '  }', '}',
                  'service lmtp {', '  unix_listener %s/private/dovecot-lmtp {' % queue, '    mode = 0600', '    user = postfix',
                  '    group = postfix', '  }', '}']
        self.write(DOVECOT_FILE, ('\n'.join([MARK] + lines) + '\n').encode(), 0o644)

    def renew_hook(self, data):
        if not data['certificate'].startswith('le:'):
            if os.path.exists(self.path(RENEW_HOOK)):
                os.unlink(self.path(RENEW_HOOK))
            return
        script = ('#!/bin/sh\n' + MARK + '\npostfix reload >/dev/null 2>&1\ndoveadm reload >/dev/null 2>&1\nexit 0\n')
        self.write(RENEW_HOOK, script.encode(), 0o755)

    def daemon(self, arguments, timeout=90):
        with tempfile.TemporaryFile() as output:
            try:
                code = subprocess.call(arguments, stdin=subprocess.DEVNULL, stdout=output, stderr=output, close_fds=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                fail('A server command timed out.', 'timeout')
            output.seek(0)
            text = output.read(8192).decode('utf-8', 'replace')
        if code != 0:
            fail('The server did not accept the change.', 'refused', ' '.join([os.path.basename(arguments[0])] + list(arguments[1:]))[:200]
                 + '\n' + printable(text))

    def service(self, name, verb, enable=False):
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        if systemctl:
            if enable:
                self.changed([systemctl, 'enable', '--', name + '.service'], 60)
            self.daemon([systemctl, verb, '--', name + '.service'])
            return
        sv = self.tool('sv')
        if sv and os.path.isdir(self.path('var/service')) and os.path.isdir(self.path('etc/sv/' + name)):
            link = self.path('var/service/' + name)
            if not os.path.lexists(link):
                if verb == 'stop':
                    return
                if verb == 'reload' and not enable:
                    verb = 'restart'
                os.symlink(self.path('etc/sv/' + name), link)
            if os.path.realpath(link) != os.path.realpath(self.path('etc/sv/' + name)):
                fail('The server operation could not be completed safely.', 'refused')
            self.runit_wait(link)
            self.daemon([sv, 'hup', link] if verb == 'reload' else [sv, '-w', '30', {'start': 'up', 'stop': 'down'}.get(verb, verb), link])
            return
        if self.tool('rc-service') and os.path.exists(self.path('etc/init.d/' + name)):
            if enable and self.tool('rc-update'):
                self.changed([self.tool('rc-update'), 'add', name, 'default'])
            self.daemon([self.tool('rc-service'), name, verb])
            return
        if name == 'opendkim':
            if verb in ('stop', 'restart', 'reload'):
                for pid in self.processes('opendkim'):
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
                for wait in range(50):
                    if not self.running('opendkim'):
                        break
                    time.sleep(0.1)
            if verb != 'stop':
                self.daemon([self.need('opendkim'), '-x', '/' + self.opendkim_config()])
            return
        if name == 'postfix':
            tool = self.need('postfix')
            if verb in ('stop', 'restart') and self.running('postfix'):
                self.daemon([tool, 'stop'])
            if verb != 'stop':
                self.daemon([tool, 'reload' if verb == 'reload' else 'start'])
            return
        if verb == 'reload':
            self.daemon([self.need('doveadm'), 'reload'])
            return
        if verb in ('stop', 'restart') and self.running('dovecot'):
            self.daemon([self.need('doveadm'), 'stop'])
            for wait in range(50):
                if not self.running('dovecot'):
                    break
                time.sleep(0.1)
        if verb != 'stop':
            self.daemon([self.need('dovecot')])

    def warning_script(self):
        sendmail = self.tool('sendmail') or '/usr/sbin/sendmail'
        return ('#!/bin/sh\n' + MARK + '\n'
                '# Dovecot runs this when a mailbox is 90% full; it mails the owner of the mailbox.\n'
                'PERCENT="$1"\nUSER="$2"\n'
                'case "$PERCENT$USER" in *[!a-z0-9@._-]*|"") exit 0;; esac\n'
                'DOMAIN="${USER#*@}"\n'
                'printf "From: Mail server <postmaster@%s>\\nTo: <%s>\\nSubject: Your mailbox is %s%% full\\n'
                'MIME-Version: 1.0\\nContent-Type: text/plain; charset=utf-8\\n\\n'
                'Your mailbox %s is %s%% full. Delete mail you no longer need, or ask for a larger mailbox.\\n" '
                '"$DOMAIN" "$USER" "$PERCENT" "$USER" "$PERCENT" | ' + sendmail + ' -i -f "postmaster@$DOMAIN" -- "$USER"\n')

    def opendkim_config(self):
        for name in OPENDKIM_CONFIGS:
            if os.path.exists(self.path(name)):
                return name
        return OPENDKIM_CONFIGS[1] if os.path.isdir(self.path('etc/opendkim')) else OPENDKIM_CONFIGS[0]

    def dkim_key(self, domain, account, fresh=False):
        private = DKIM_DIR + '/' + domain + '.private'
        if fresh or not os.path.exists(self.path(private)):
            os.makedirs(self.path(DKIM_DIR), mode=0o700, exist_ok=True)
            temporary = self.path(DKIM_DIR + '/.nito-key')
            if os.path.exists(temporary):
                os.unlink(temporary)
            self.changed([self.need('openssl'), 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', temporary], 120)
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path(private))
        if self.owner == 0 and os.geteuid() == 0:
            os.chown(self.path(DKIM_DIR), account.pw_uid, account.pw_gid)
            os.chmod(self.path(DKIM_DIR), 0o700)
            os.chown(self.path(private), account.pw_uid, account.pw_gid)
        os.chmod(self.path(private), 0o600)
        output = self.changed([self.need('openssl'), 'pkey', '-in', self.path(private), '-pubout'], 30)
        key = ''.join(line.strip() for line in output.splitlines() if line.strip() and not line.startswith('-----'))
        if not re.fullmatch(r'[A-Za-z0-9+/=]{200,800}', key):
            fail('The server operation could not be completed safely.', 'uncertain', 'DKIM')
        return key

    def configure_opendkim(self, data, config, saved):
        settings = self.postfix_settings()
        if not data['dkim']:
            if settings.get('smtpd_milters', '').strip() == DKIM_MILTER:
                self.changed(self.postconf('-X', 'smtpd_milters', 'non_smtpd_milters', 'milter_default_action'))
            return
        try:
            account = pwd.getpwnam('opendkim')
        except KeyError:
            fail('Install OpenDKIM first.', 'refused')
        fresh = data.pop('freshKey', None)
        data['dkimKeys'] = {domain: self.dkim_key(domain, account, fresh == domain) for domain in data['domains']}
        keys = ''.join('%s._domainkey.%s %s:%s:/%s/%s.private\n' % (DKIM_SELECTOR, name, name, DKIM_SELECTOR, DKIM_DIR, name)
                       for name in data['domains'])
        signing = ''.join('*@%s %s._domainkey.%s\n' % (name, DKIM_SELECTOR, name) for name in data['domains'])
        for name, text in (('keytable', keys), ('signingtable', signing)):
            self.write(DKIM_DIR + '/' + name, (MARK + '\n' + text).encode(), 0o600, account.pw_uid, account.pw_gid)
        if config and saved.get(config) is not None and not os.path.exists(self.path(BACKUP_DIR + '/' + config.replace('/', '_'))):
            os.makedirs(self.path(BACKUP_DIR), mode=0o700, exist_ok=True)
            self.write(BACKUP_DIR + '/' + config.replace('/', '_'), saved[config][0], 0o600)
        old = self.read_text(config) if config else ''
        found = dict(re.findall(r'(?m)^\s*(UserID|PidFile)\s+(\S+)\s*$', old))
        user = found.get('UserID', 'opendkim') if re.fullmatch(r'[a-z_][a-z0-9_:-]{0,63}', found.get('UserID', 'opendkim')) else 'opendkim'
        pid = found.get('PidFile', '/run/opendkim/opendkim.pid') if re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}', found.get('PidFile', '/run/opendkim/opendkim.pid')) else '/run/opendkim/opendkim.pid'
        lines = [MARK, 'Syslog yes', 'UMask 007', 'UserID ' + user, 'PidFile ' + pid, 'Mode s', 'Canonicalization relaxed/simple',
                 'OversignHeaders From', 'Socket ' + DKIM_SOCKET, 'KeyTable file:/%s/keytable' % DKIM_DIR,
                 'SigningTable refile:/%s/signingtable' % DKIM_DIR]
        self.write(config, ('\n'.join(lines) + '\n').encode(), 0o644)
        os.makedirs(self.path(os.path.dirname(pid).lstrip('/')), exist_ok=True)
        if self.owner == 0 and os.geteuid() == 0:
            os.chown(self.path(os.path.dirname(pid).lstrip('/')), account.pw_uid, account.pw_gid)
        code, output, error = self.text([self.need('opendkim'), '-n', '-x', self.path(config)], 30)
        if code != 0:
            fail('OpenDKIM did not accept the new settings.', 'refused', printable(error or output, 1500))
        self.changed(self.postconf('-e', 'smtpd_milters=' + DKIM_MILTER, 'non_smtpd_milters=$smtpd_milters', 'milter_default_action=accept'))

    def mail_newkey(self, action, before):
        data = self.managed(before)
        domain = action.get('domain')
        if not data['dkim'] or domain not in data['domains']:
            fail('The server management request is invalid.')
        data['freshKey'] = domain
        self.apply_all(data, False)

    def nameservers(self):
        found = []
        for line in self.read_text(RESOLV, 65536).splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver':
                try:
                    found.append(str(ipaddress.ip_address(parts[1].split('%')[0])))
                except ValueError:
                    continue
        return found[:3] or ['127.0.0.1']

    def dns_query(self, name, kind, deadline=None):
        qtype = DNS_TYPES[kind]
        question = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.rstrip('.').split('.')) + b'\0'
        deadline = deadline or time.monotonic() + 6
        for server in self.nameservers():
            ident = secrets.randbelow(65536)
            packet = struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 0) + question + struct.pack('!HH', qtype, 1)
            family = socket.AF_INET6 if ':' in server else socket.AF_INET
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(min(2.5, remaining))
                    sock.sendto(packet, (server, self.dns_port))
                    reply = sock.recv(4096)
                if len(reply) > 3 and reply[2] & 0x02:
                    with socket.create_connection((server, self.dns_port), timeout=min(3, max(0.5, deadline - time.monotonic()))) as sock:
                        sock.sendall(struct.pack('!H', len(packet)) + packet)
                        size = struct.unpack('!H', self.receive(sock, 2))[0]
                        reply = self.receive(sock, size)
                return dns_answers(reply, ident, qtype), True
            except (OSError, ValueError, struct.error, IndexError):
                continue
        return [], False

    @staticmethod
    def receive(sock, size):
        data = b''
        while len(data) < size:
            part = sock.recv(size - len(data))
            if not part:
                raise ValueError('closed')
            data += part
        return data

    def server_dns(self, data, deadline=None):
        host, deadline = data['hostname'], deadline or time.monotonic() + 25
        server = self.login.get('server', '') if isinstance(self.login.get('server', ''), str) else ''
        addresses, ok = self.dns_query(host, 'A', min(deadline, time.monotonic() + 6))
        public = bool(re.fullmatch(r'[0-9.]{7,15}', server)) and not ipaddress.ip_address(server).is_private
        expected = server if public else (addresses[0] if addresses else server if re.fullmatch(r'[0-9.]{7,15}', server) else '')
        status = 'unknown' if not ok else 'missing' if not addresses else 'correct' if not public or server in addresses else 'different'
        records = [{'record': 'A', 'name': host, 'value': expected, 'found': addresses, 'where': 'domain', 'status': status}]
        address = addresses[0] if addresses else (server if re.fullmatch(r'[0-9.]{7,15}', server) else '')
        if address:
            found, done = self.dns_query('.'.join(reversed(address.split('.'))) + '.in-addr.arpa', 'PTR', min(deadline, time.monotonic() + 6))
            ptr = 'unknown' if not done else 'correct' if host in found else 'different' if found else 'missing'
            records.append({'record': 'PTR', 'name': address, 'value': host, 'found': found, 'where': 'server', 'status': ptr})
        else:
            records.append({'record': 'PTR', 'name': '', 'value': host, 'found': [], 'where': 'server', 'status': 'unknown' if not ok else 'missing'})
        for record in records:
            record['found'] = [printable(item, 600) for item in record['found'][:5]]
        return {'domain': host, 'records': records}

    def dns_report(self, data, domain, deadline=None):
        host, deadline = data['hostname'], deadline or time.monotonic() + 25
        def ask(name, kind):
            return self.dns_query(name, kind, min(deadline, time.monotonic() + 6))
        def judged(found, ok, good, present):
            return 'unknown' if not ok else 'correct' if good else 'different' if present else 'missing'
        records = []
        addresses, ok = ask(host, 'A')
        server = self.login.get('server', '') if isinstance(self.login.get('server', ''), str) else ''
        address = addresses[0] if addresses else (server if re.fullmatch(r'[0-9.]{7,15}', server) else '')
        if address:
            reverse = '.'.join(reversed(address.split('.'))) + '.in-addr.arpa'
            found, done = ask(reverse, 'PTR')
            records.append({'record': 'PTR', 'name': address, 'value': host, 'found': found, 'where': 'server',
                            'status': judged(found, done, host in found, found)})
        else:
            records.append({'record': 'PTR', 'name': '', 'value': host, 'found': [], 'where': 'server', 'status': 'unknown' if not ok else 'missing'})
        found, done = ask(domain, 'MX')
        records.append({'record': 'MX', 'name': domain, 'value': '10 ' + host, 'found': found, 'where': 'domain',
                        'status': judged(found, done, host in found, found)})
        texts, done = ask(domain, 'TXT')
        spf = [text for text in texts if text.lower().startswith('v=spf1')]
        allowed = {'mx', '+mx', 'a:' + host, '+a:' + host} | {prefix + 'ip4:' + item for item in addresses for prefix in ('', '+')}
        good = len(spf) == 1 and bool(allowed & set(spf[0].lower().split()))
        records.append({'record': 'SPF', 'name': domain, 'value': 'v=spf1 mx -all', 'found': spf, 'where': 'domain',
                        'status': judged(spf, done, good, spf)})
        key = data['dkimKeys'].get(domain, '')
        name = DKIM_SELECTOR + '._domainkey.' + domain
        if data['dkim'] and key:
            found, done = ask(name, 'TXT')
            good = any(('p=' + key) in text.replace(' ', '') for text in found)
            records.append({'record': 'DKIM', 'name': name, 'value': 'v=DKIM1; k=rsa; p=' + key, 'found': found, 'where': 'domain',
                            'status': judged(found, done, good, found)})
        else:
            records.append({'record': 'DKIM', 'name': name, 'value': '', 'found': [], 'where': 'domain', 'status': 'off'})
        found, done = ask('_dmarc.' + domain, 'TXT')
        dmarc = [text for text in found if text.lower().startswith('v=dmarc1')]
        records.append({'record': 'DMARC', 'name': '_dmarc.' + domain, 'value': 'v=DMARC1; p=quarantine; rua=mailto:postmaster@' + domain,
                        'found': dmarc, 'where': 'domain', 'status': judged(dmarc, done, len(dmarc) == 1, found)})
        for record in records:
            record['found'] = [printable(item, 600) for item in record['found'][:5]]
        return {'domain': domain, 'records': records}

    def mail_dovecot(self, action, before):
        data = self.managed(before)
        wanted = {name: action.get(name) for name in DOVECOT_DEFAULTS}
        if (any(not isinstance(wanted[name], bool) for name in ('imaps', 'imap', 'warn', 'rev2')) or wanted['tls'] not in ('1.2', '1.3')
                or wanted['quota'] not in QUOTAS or isinstance(wanted['quota'], bool) or not (wanted['imaps'] or wanted['imap'])
                or (wanted['rev2'] and not before['rev2Available'])):
            fail('The server management request is invalid.', 'invalid')
        opened = self.wanted_ports(data)
        data['dovecot'] = wanted
        self.apply_all(data, False)
        return self.firewall_ports(opened, data)

    def mail_testlogin(self, action, before):
        data = self.managed(before)
        address = self.address(action, data)
        password = self.password(action)
        if not before['dovecotRunning']:
            fail('Dovecot is not running.', 'refused')
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            if data['dovecot']['imaps']:
                client = imaplib.IMAP4_SSL('127.0.0.1', 993, ssl_context=context, timeout=15)
            else:
                client = imaplib.IMAP4('127.0.0.1', 143, timeout=15)
                client.starttls(ssl_context=context)
        except (OSError, imaplib.IMAP4.error) as error:
            fail('Dovecot did not answer on this server.', 'refused', printable(str(error), 300))
        try:
            client.login(address, password)
            result = True
        except imaplib.IMAP4.error:
            result = False
        finally:
            try:
                client.logout()
            except (OSError, imaplib.IMAP4.error):
                pass
        return {'loginOk': result, 'loginAddress': address}

    def firewall_ports(self, opened, data):
        wanted = self.wanted_ports(data)
        added = self.open_ports(wanted)
        closed = self.close_ports([port for port in opened if port not in wanted])
        return {'firewallWarning': not (added and closed)}

    def close_ports(self, ports):
        keep = {22, self.login.get('port') or 22}
        ports = [port for port in ports if port not in keep]
        if not ports:
            return True
        try:
            kind, active = self.firewall_kind()
        except (Error, OSError):
            return True
        if not active or kind not in ('ufw', 'firewalld'):
            return True
        if kind == 'ufw':
            tool = self.need('ufw')
            return all(self.text([tool, 'delete', 'allow', '%d/tcp' % port], 30)[0] == 0 for port in ports)
        tool = self.need('firewall-cmd')
        zone = self.firewalld_zone(tool)
        if zone is None:
            return False
        return all(self.text([tool] + extra + ['--zone=' + zone, '--remove-port=%d/tcp' % port], 30)[0] == 0
                   for port in ports for extra in ([], ['--permanent']))

    def open_ports(self, ports):
        try:
            kind, active = self.firewall_kind()
        except (Error, OSError):
            return True
        if not active or kind not in ('ufw', 'firewalld'):
            return True
        if kind == 'ufw':
            tool = self.need('ufw')
            for port in ports:
                if self.text([tool, 'allow', '%d/tcp' % port], 30)[0] != 0:
                    return False
            return True
        tool = self.need('firewall-cmd')
        zone = self.firewalld_zone(tool)
        if zone is None:
            return False
        for port in ports:
            for extra in ([], ['--permanent']):
                if self.text([tool] + extra + ['--zone=' + zone, '--add-port=%d/tcp' % port], 30)[0] != 0:
                    return False
        return True

    def firewalld_zone(self, tool):
        zones = [line.split()[0] for line in self.text([tool, '--get-active-zones'])[1].splitlines() if line.strip() and not line[0].isspace()]
        zones = [zone for zone in zones if ZONE_NAME.fullmatch(zone)]
        if len(zones) == 1:
            return zones[0]
        server = self.login.get('server', '') if isinstance(self.login.get('server', ''), str) else ''
        if server and self.tool('ip'):
            for line in self.text([self.tool('ip'), '-o', 'addr', 'show'])[1].splitlines():
                parts = line.split()
                if len(parts) > 3 and parts[3].split('/')[0] == server:
                    zone = self.text([tool, '--get-zone-of-interface=' + parts[1]])[1].strip()
                    if ZONE_NAME.fullmatch(zone):
                        return zone
        zone = self.text([tool, '--get-default-zone'])[1].strip()
        return zone if ZONE_NAME.fullmatch(zone) else None

    def address(self, action, data, exists=True):
        address = action.get('address')
        if not isinstance(address, str) or address.count('@') != 1:
            fail('The server management request is invalid.', 'invalid')
        local, domain = address.split('@')
        if not LOCAL.fullmatch(local) or '..' in local or domain not in data['domains']:
            fail('The server management request is invalid.', 'invalid')
        if exists != (address in data['mailboxes']):
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
        return address

    @staticmethod
    def password(action):
        password = action.get('password')
        if not isinstance(password, str) or not 8 <= len(password) <= 256 or re.search(r'[\x00-\x1f\x7f]', password):
            fail('Use 8 to 256 characters for the password.', 'invalid')
        return password

    @staticmethod
    def quota(action):
        quota = action.get('quota')
        if isinstance(quota, bool) or not isinstance(quota, int) or not (quota in QUOTAS or 1 <= quota <= MAX_QUOTA):
            fail('The server management request is invalid.', 'invalid')
        return quota

    def save_mailboxes(self, data):
        if len(data['mailboxes']) > MAX_MAILBOXES:
            fail('The server management request is invalid.', 'invalid')
        account = self.vmail()
        dovecot = version_tuple(self.dovecot_version())
        saved = self.keep((USERS_FILE, DENY_FILE, MAPS_DIR + '/domains', MAPS_DIR + '/mailboxes', MAPS_DIR + '/senders', STATE_FILE))
        try:
            self.write_users(data, account, dovecot)
            self.write_maps(data)
            self.write(STATE_FILE, (json.dumps(data, indent=1, sort_keys=True) + '\n').encode(), 0o600)
            if self.running('postfix'):
                self.service('postfix', 'reload')
        except BaseException:
            self.restore(saved)
            raise

    def mail_mailbox(self, action, before):
        data = self.managed(before)
        address = self.address(action, data, False)
        data['mailboxes'][address] = {'hash': new_hash(self.password(action)), 'quota': self.quota(action), 'disabled': False}
        self.save_mailboxes(data)

    def mail_edit(self, action, before):
        data = self.managed(before)
        data['mailboxes'][self.address(action, data)]['quota'] = self.quota(action)
        self.save_mailboxes(data)

    def mail_password(self, action, before):
        data = self.managed(before)
        data['mailboxes'][self.address(action, data)]['hash'] = new_hash(self.password(action))
        self.save_mailboxes(data)

    def mail_disable(self, action, before):
        data = self.managed(before)
        data['mailboxes'][self.address(action, data)]['disabled'] = True
        self.save_mailboxes(data)

    def mail_enable(self, action, before):
        data = self.managed(before)
        data['mailboxes'][self.address(action, data)]['disabled'] = False
        self.save_mailboxes(data)

    def mail_delete(self, action, before):
        data = self.managed(before)
        address = self.address(action, data)
        if not isinstance(action.get('removeMail'), bool):
            fail('The server management request is invalid.', 'invalid')
        del data['mailboxes'][address]
        self.save_mailboxes(data)
        if action['removeMail']:
            local, domain = address.split('@')
            self.remove_tree(VMAIL + '/' + domain + '/' + local)
            self.remove_empty(VMAIL + '/' + domain)

    def mail_removedomain(self, action, before):
        data = self.managed(before)
        domain = action.get('domain')
        if set(action) != {'kind', 'domain'} or not isinstance(domain, str) or domain not in data['domains']:
            fail('The server management request is invalid.', 'invalid')
        boxes = [address for address in data['mailboxes'] if address.split('@')[1] == domain]
        for address in boxes:
            del data['mailboxes'][address]
        data['domains'] = [name for name in data['domains'] if name != domain]
        data['dkimKeys'].pop(domain, None)
        self.apply_all(data, False)
        for address in boxes:
            self.remove_tree(VMAIL + '/' + domain + '/' + address.split('@')[0])
        self.remove_empty(VMAIL + '/' + domain)
        if os.path.exists(self.path(DKIM_DIR + '/' + domain + '.private')):
            os.unlink(self.path(DKIM_DIR + '/' + domain + '.private'))

    def remove_tree(self, name):
        path = self.path(name)
        if os.path.islink(path) or not os.path.isdir(path):
            return
        if os.path.dirname(os.path.dirname(os.path.realpath(path))) != os.path.realpath(self.path(VMAIL)):
            fail('The server operation could not be completed safely.', 'uncertain', name)
        shutil.rmtree(path)

    def remove_empty(self, name):
        try:
            os.rmdir(self.path(name))
        except OSError:
            pass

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
        if manager == 'xbps':
            return self.text([self.need('xbps-query'), name], 30)[0] == 0
        if manager == 'emerge':
            category, _, package = name.partition('/')
            return bool(package) and any(os.path.isdir(path) for path in glob.glob(self.path('var/db/pkg/%s/%s-[0-9]*' % (category, package))))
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
        elif manager == 'xbps':
            command = [self.need('xbps-remove'), '-y'] + names
        elif manager == 'emerge':
            command = [tool, '--unmerge'] + names
        else:
            command = [tool, '-y', 'remove'] + names
        extra = sorted({name for name in taken if name not in names and not any(re.fullmatch(pattern, name) for pattern in allowed)})
        return manager, command, extra

    def checked_upload(self, upload):
        if (not isinstance(upload, dict) or set(upload) != {'certificate', 'key'} or not all(isinstance(value, str) for value in upload.values())
                or not 0 < len(upload['certificate']) <= 65536 or not 0 < len(upload['key']) <= 65536
                or '-----BEGIN CERTIFICATE-----' not in upload['certificate'] or 'PRIVATE KEY-----' not in upload['key']):
            fail('The server management request is invalid.', 'invalid')
        openssl = self.need('openssl')
        with tempfile.TemporaryDirectory() as folder:
            cert, key = os.path.join(folder, 'cert.pem'), os.path.join(folder, 'key.pem')
            for path, text in ((cert, upload['certificate']), (key, upload['key'])):
                with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='ascii') as handle:
                    handle.write(text)
            code, public, _ = self.text([openssl, 'x509', '-in', cert, '-noout', '-pubkey'], 30)
            if code or self.text([openssl, 'x509', '-in', cert, '-noout', '-checkend', '0'], 30)[0]:
                fail('The certificate cannot be used: it is damaged or expired.', 'invalid')
            code, own, _ = self.text([openssl, 'pkey', '-in', key, '-pubout'], 30)
            if code or own.strip() != public.strip():
                fail('The key file does not belong to the certificate.', 'invalid')
        return upload['certificate'].encode('ascii'), upload['key'].encode('ascii')

    def certbot_tool(self):
        if self.tool('certbot'):
            return self.tool('certbot')
        snap = self.path('snap/bin/certbot')
        try:
            return self.trusted(snap) if os.path.exists(snap) else None
        except Error:
            return None

    def mail_letsencrypt(self, action, before):
        name, email = action.get('name'), action.get('email', '')
        if set(action) - {'kind', 'name', 'email'} or not isinstance(name, str) or not DOMAIN.fullmatch(name) or not isinstance(email, str):
            fail('The server management request is invalid.', 'invalid')
        if email and not EMAIL.fullmatch(email):
            fail('Enter a valid email address or leave it empty.', 'invalid')
        certbot = self.certbot_tool()
        if not certbot:
            fail('Certbot is not installed on this server.', 'blocked')
        if self.processes('nginx') and re.search(r'(?m)^\* nginx$', self.text([certbot, 'plugins'], 120)[1]):
            method = ['--nginx']
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(2)
                if probe.connect_ex(('127.0.0.1', 80)) == 0:
                    fail('Port 80 is in use on this server. Let’s Encrypt cannot check the name this way.', 'blocked')
            method = ['--standalone']
        warning = method == ['--standalone'] and not self.open_ports([80])
        command = [certbot, 'certonly', '--non-interactive', '--agree-tos', '--no-eff-email'] + (
            ['-m', email] if email else ['--register-unsafely-without-email']) + ['--cert-name', name, '-d', name] + method
        folder = self.job_folder(True)
        task = os.path.join(folder, 'task')
        if os.path.exists(task):
            os.unlink(task)
        self.package_job('', 'package', self.runner('letsencrypt_job', json.dumps(command)))
        with open(task, 'w', encoding='utf-8') as handle:
            handle.write('letsencrypt ' + name + '\n')
        return {'firewallWarning': True} if warning else {}

    def letsencrypt_job(self, argument):
        command = json.loads(argument)
        sys.stdout.flush()
        if subprocess.call(command, stdin=subprocess.DEVNULL) != 0:
            return 1
        systemctl = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        for timer in CERTBOT_TIMERS if systemctl else ():
            if self.text([systemctl, 'cat', '--', timer], 30)[0] == 0:
                self.text([systemctl, 'enable', '--now', '--', timer], 60)
                break
        print('Done')
        sys.stdout.flush()
        return 0

    def mail_removecertificate(self, action, before):
        if set(action) == {'kind', 'own'}:
            if action['own'] is not True or 'own' not in [item['id'] for item in before['certificates']]:
                fail('The server management request is invalid.', 'invalid')
            data = self.load() if before['managed'] else None
            if data and data.get('certificate') == 'own':
                fail('Mail uses this certificate. Choose another certificate and Apply first.', 'refused')
            for name in (OWN_KEY, OWN_CERT):
                if os.path.lexists(self.path(name)):
                    os.unlink(self.path(name))
            return {}
        name = action.get('name')
        if set(action) != {'kind', 'name'} or not isinstance(name, str) or 'le:' + name not in [item['id'] for item in before['certificates']]:
            fail('The server management request is invalid.', 'invalid')
        data = self.load() if before['managed'] else None
        if data and data.get('certificate') == 'le:' + name:
            fail('Mail uses this certificate. Choose another certificate and Apply first.', 'refused')
        marker = '/live/' + name + '/'
        for root, folders, files in os.walk(self.path('etc/nginx')):
            for item in files[:2000]:
                if marker in self.read_text(os.path.relpath(os.path.join(root, item), self.root), 1 << 20):
                    fail('Another program uses this certificate.', 'refused', os.path.join(root, item)[len(self.root.rstrip('/')):])
        certbot = self.certbot_tool()
        if not certbot:
            fail('Certbot is not installed on this server.', 'blocked')
        self.changed([certbot, 'delete', '--non-interactive', '--cert-name', name], 120)
        return {}

    def mail_uninstall(self, action, before):
        if set(action) != {'kind', 'deleteMail'} or not isinstance(action['deleteMail'], bool):
            fail('The server management request is invalid.')
        if not before['managed'] and before['foreign']:
            fail('Postfix or Dovecot is already set up outside Nito. Nito does not change it.', 'refused', ', '.join(before['foreign']))
        manager, tool = self.package_manager()
        key = 'dnf' if manager in ('dnf', 'yum', 'microdnf') else manager
        packages = PACKAGES.get(key, []) + DKIM_PACKAGES.get(key, []) + MAIL_EXTRA.get(key, [])
        manager, command, extra = self.removal(packages, MAIL_PARTS)
        if extra:
            fail('Other programs on this server need these packages. Nito does not remove them.', 'refused', ', '.join(extra[:20]))
        if command is None and not os.path.exists(self.path(MAIL_DIR)):
            fail('Postfix and Dovecot are not installed on this server.', 'refused')
        if command:
            holder, busy = self.holder(manager), self.manager_busy(manager)
            if busy and not holder and not self.waits(manager, command[0]):
                fail('The package manager is busy on this server. Try again later.', 'refused', busy)
        for name in ('opendkim', 'dovecot', 'postfix'):
            try:
                if self.running(name):
                    self.service(name, 'stop')
            except (Error, OSError):
                pass
        config = self.opendkim_config()
        for name in [POSTFIX_DIR + '/main.cf', POSTFIX_DIR + '/master.cf', DOVECOT_DIR + '/conf.d/10-auth.conf', DOVECOT_DIR + '/dovecot.conf'] + list(OPENDKIM_CONFIGS):
            backup = self.path(BACKUP_DIR + '/' + name.replace('/', '_'))
            if os.path.isfile(backup) and not os.path.islink(backup) and os.path.isdir(os.path.dirname(self.path(name))):
                with open(backup, 'rb') as handle:
                    self.write(name, handle.read(), 0o644)
            elif name in (DOVECOT_DIR + '/dovecot.conf', config) and self.read_text(name, 200).startswith(MARK):
                os.unlink(self.path(name))
        for name in (DOVECOT_FILE, USERS_FILE, DENY_FILE, RENEW_HOOK) + tuple(MAPS_DIR + '/' + item for item in ('domains', 'mailboxes', 'senders')):
            if os.path.isfile(self.path(name)) and not os.path.islink(self.path(name)):
                os.unlink(self.path(name))
        self.remove_empty(MAPS_DIR)
        if action['deleteMail']:
            folder = self.path(VMAIL)
            if os.path.isdir(folder) and not os.path.islink(folder):
                shutil.rmtree(folder)
            try:
                entry = pwd.getpwnam('vmail')
            except KeyError:
                entry = None
            if entry and entry.pw_dir == '/' + VMAIL and entry.pw_uid != 0:
                if self.tool('userdel'):
                    self.text([self.tool('userdel'), 'vmail'], 60)
                elif self.tool('deluser'):
                    self.text([self.tool('deluser'), 'vmail'], 60)
                    if self.tool('delgroup'):
                        self.text([self.tool('delgroup'), 'vmail'], 60)
        folder = self.path(MAIL_DIR)
        if os.path.isdir(folder) and not os.path.islink(folder):
            shutil.rmtree(folder)
        if not command:
            return {}
        folder = self.job_folder(True)
        task = os.path.join(folder, 'task')
        if os.path.exists(task):
            os.unlink(task)
        self.package_job(manager, 'package', self.runner('remove_job', json.dumps(command)))
        with open(task, 'w', encoding='utf-8') as handle:
            handle.write('uninstall\n')
        return {}

    def remove_job(self, argument):
        command = json.loads(argument)
        sys.stdout.flush()
        if subprocess.call(command, stdin=subprocess.DEVNULL) != 0:
            return 1
        for name in (DOVECOT_DIR + '/conf.d', DOVECOT_DIR, POSTFIX_DIR, 'etc/opendkim'):
            self.remove_empty(name)
        print('Done')
        sys.stdout.flush()
        return 0

    def mail_restart(self, action, before):
        name = action.get('service')
        if name not in ('postfix', 'dovecot') or not before[name]:
            fail('The server management request is invalid.')
        self.managed(before)
        self.service(name, 'restart')

    def mail_queue(self, limit=500):
        tool = self.tool('postqueue')
        if not tool:
            return None
        try:
            code, output, _ = self.text([tool, '-j'], 20)
        except Error:
            return None
        if code != 0:
            return None
        queue = []
        for line in output.splitlines():
            if len(queue) >= limit:
                break
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            recipients = []
            for entry in item.get('recipients') or []:
                if isinstance(entry, dict) and len(recipients) < 20:
                    recipients.append({'address': printable(str(entry.get('address', '')), 254),
                                       'reason': printable(str(entry.get('delay_reason', '')), 400)})
            arrival, size = item.get('arrival_time'), item.get('message_size')
            queue.append({'id': printable(str(item.get('queue_id', '')), 32), 'queue': printable(str(item.get('queue_name', '')), 16),
                          'sender': printable(str(item.get('sender', '')), 254), 'recipients': recipients,
                          'arrival': arrival if isinstance(arrival, int) and arrival > 0 else 0,
                          'size': size if isinstance(size, int) and size >= 0 else 0})
        queue.sort(key=lambda entry: entry['arrival'], reverse=True)
        return queue

    def mail_clearqueue(self, action, before):
        self.managed(before)
        self.changed([self.need('postsuper'), '-d', 'ALL'], 120)

    def queued(self, action, before):
        self.managed(before)
        name = action.get('id')
        if not isinstance(name, str) or not re.fullmatch(r'[0-9A-Za-z]{5,32}', name):
            fail('The server management request is invalid.')
        found = next((item for item in before.get('queue') or [] if item['id'] == name), None)
        if not found:
            fail('This message is no longer in the queue.', 'changed')
        return found

    def mail_queueretry(self, action, before):
        found = self.queued(action, before)
        if found['queue'] != 'deferred':
            fail('The server management request is invalid.')
        self.changed([self.need('postqueue'), '-i', found['id']], 60)

    def mail_queuedelete(self, action, before):
        found = self.queued(action, before)
        self.changed([self.need('postsuper'), '-d', found['id']], 60)

    PORT25_FAILURE = re.compile(r'\[([0-9A-Fa-f.:]{2,45})\]:25: (?:Connection timed out|Network is unreachable|No route to host)')

    def port25_suspect(self, queue):
        return any(self.PORT25_FAILURE.search(item.get('reason', '')) for entry in queue or [] for item in entry['recipients'])

    def connect_port(self, host, port, timeout):
        try:
            with socket.create_connection((host, port), timeout):
                return True
        except OSError:
            return False

    def port25_state(self, queue):
        cache = self.path(JOB_DIRECTORY + '.port25')
        try:
            info = os.lstat(cache)
            if stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and time.time() - info.st_mtime < 600:
                with open(cache, encoding='utf-8') as handle:
                    kept = handle.read(20).strip()
                if kept in ('open', 'closed'):
                    return kept
        except OSError:
            pass
        targets = []
        for entry in queue:
            for item in entry['recipients']:
                match = self.PORT25_FAILURE.search(item.get('reason', ''))
                if match and match.group(1) not in targets:
                    targets.append(match.group(1))
        deadline = time.monotonic() + 9
        result = 'closed'
        for host in targets[:3] + ['gmail-smtp-in.l.google.com']:
            left = deadline - time.monotonic()
            if left <= 0.5:
                break
            if self.connect_port(host, 25, min(4, left)):
                result = 'open'
                break
        try:
            with open(cache + '.tmp', 'w', encoding='utf-8') as handle:
                handle.write(result + '\n')
            os.chmod(cache + '.tmp', 0o600)
            os.replace(cache + '.tmp', cache)
        except OSError:
            pass
        return result

    def mail_testmail(self, action, before):
        data = self.managed(before)
        target = action.get('to')
        if not isinstance(target, str) or not EMAIL.fullmatch(target):
            fail('Enter a valid mail address.', 'invalid')
        domain = action.get('domain')
        if not isinstance(domain, str) or domain not in data['domains']:
            fail('The server management request is invalid.')
        sender = 'postmaster@' + domain
        message = ('From: Nito <%s>\nTo: <%s>\nSubject: Nito test mail\nDate: %s\nMessage-ID: <%s@%s>\nMIME-Version: 1.0\n'
                   'Content-Type: text/plain; charset=utf-8\n\nThis test mail was sent by Nito from %s.\n'
                   % (sender, target, time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime()), secrets.token_hex(12),
                      data['hostname'], data['hostname']))
        sendmail = self.tool('sendmail') or self.need('sendmail')
        code, output, error = self.run([sendmail, '-i', '-f', sender, '--', target], message.encode(), 30)
        if code != 0:
            fail('Postfix did not accept the test mail.', 'refused', printable(error or output))

def mail_main():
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
            helper = Mail(login)
            response = helper.handle_mail(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code, 'detail': error.detail}
        if helper is not None and error.code in ('refused', 'changed', 'invalid', 'uncertain'):
            try:
                helper.postfix_values = None
                response['state'] = helper.mail_state()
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
    mail_main()
