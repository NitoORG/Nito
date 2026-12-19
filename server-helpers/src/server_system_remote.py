import base64
import codecs
import fcntl
import glob
import hashlib
import ipaddress
import json
import math
import os
import pwd
import re
import resource
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import time

MAX_REQUEST = 2 * 1024 * 1024
MAX_ROWS = 2000
MAX_LOG_BYTES = 256 * 1024
PG_MAJORS = (19, 18, 17)
APT_WAIT_SECONDS = 600
APT_HOOK_GRACE = 10
APT_HOOK_FORCE = 5
LOG_PART = 32 * 1024
LOG_ID = re.compile(r'[0-9]{1,24}:[0-9]{1,24}:[0-9]{1,24}')
TOPICS = ('updates', 'firewall', 'logs', 'swap', 'reboot')
PROGRAM_DIRECTORIES = ('/usr/sbin', '/sbin', '/usr/bin', '/bin')
JOB_DIRECTORY = 'run/nito-system'
MANAGERS = (('apt', 'apt-get'), ('dnf', 'dnf'), ('yum', 'yum'), ('microdnf', 'microdnf'), ('tdnf', 'tdnf'), ('zypper', 'zypper'),
            ('pacman', 'pacman'), ('apk', 'apk'), ('xbps', 'xbps-install'), ('emerge', 'emerge'), ('swupd', 'swupd'))
FAMILIES = {'apt': ('debian', 'ubuntu'), 'dnf': ('fedora', 'rhel', 'centos'), 'yum': ('rhel', 'centos', 'amzn'), 'tdnf': ('photon',),
            'zypper': ('suse', 'opensuse', 'sles'), 'pacman': ('arch',), 'apk': ('alpine',), 'xbps': ('void',), 'emerge': ('gentoo',),
            'swupd': ('clear-linux-os',)}
FIREWALL_PACKAGES = {'apt': 'ufw', 'pacman': 'ufw', 'apk': 'ufw', 'xbps': 'ufw', 'emerge': 'net-firewall/ufw', 'dnf': 'firewalld',
                     'yum': 'firewalld', 'microdnf': 'firewalld', 'tdnf': 'firewalld', 'zypper': 'firewalld'}
BUSY_PROGRAMS = {'apt': ('apt', 'apt-get', 'dpkg', 'aptitude'), 'dnf': ('dnf', 'dnf5', 'yum', 'rpm', 'dnf-automatic'),
                 'yum': ('yum', 'rpm'), 'microdnf': ('microdnf', 'rpm'), 'tdnf': ('tdnf', 'rpm'),
                 'zypper': ('zypper', 'rpm', 'transactional-u'), 'rpm-ostree': (), 'pacman': ('pacman',), 'apk': (),
                 'xbps': ('xbps-install', 'xbps-remove'), 'emerge': ('emerge',), 'swupd': ('swupd',)}
UNIT = re.compile(r'[A-Za-z0-9@_.:\\-]{1,200}\.service')
SWAP_SECONDS, SWAP_RESERVE = 62, 20
SWAP_SYSTEMS = ('ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'f2fs', 'jfs', 'reiserfs')
GUARD_SECONDS = 60
ZONE_NAME = re.compile(r'[A-Za-z0-9_+.-]{1,64}')
OUT_POLICY = 'nito-out'
PORT = re.compile(r'([0-9]{1,5})(?:[:-]([0-9]{1,5}))?')
LOG_FILES = ('syslog', 'messages', 'auth.log', 'secure', 'kern.log', 'cron', 'cron.log', 'boot.log', 'dmesg', 'mail.log', 'maillog',
             'dpkg.log', 'apt/history.log', 'unattended-upgrades/unattended-upgrades.log', 'dnf.log', 'dnf.rpm.log', 'dnf5.log',
             'yum.log', 'zypper.log', 'zypp/history', 'pacman.log', 'ufw.log', 'firewalld', 'fail2ban.log', 'audit/audit.log',
             'cloud-init.log', 'nginx/error.log', 'nginx/access.log', 'apache2/error.log', 'apache2/access.log', 'httpd/error_log',
             'httpd/access_log', 'mysql/error.log', 'mariadb/mariadb.log', 'mysqld.log', 'valkey/valkey-server.log', 'valkey/valkey.log',
             'docker.log', 'haproxy.log', 'php-fpm.log')
LOG_PATTERNS = ('postgresql/*.log', 'php*-fpm.log', 'caddy/*.log')
FIREWALL_PACKET = re.compile(r'\bIN=\S* OUT=\S*.*\bSRC=')
FIREWALL_UNITS = ('ufw', 'firewalld', 'nftables', 'iptables', 'ip6tables', 'netfilter-persistent', 'shorewall', 'shorewall6', 'csf', 'lfd',
                  'ferm', 'ulogd', 'ulogd2')
FIREWALL_FILES = ('ufw.log', 'firewalld', 'lfd.log', 'ulog/syslogemu.log', 'ulogd/syslogemu.log', 'ulogd_syslogemu.log', 'ulogd.log',
                  'shorewall-init.log')
KERNEL_FILES = ('kern.log', 'messages', 'syslog')
JOURNALS = (('journal', ()), ('journal-errors', ('-p', '3')), ('journal-kernel', ('-k',)),
            ('journal-logins', ('-t', 'sshd', '-t', 'sshd-session', '-t', 'sudo', '-t', 'su', '-t', 'login', '-t', 'systemd-logind')))

class Error(Exception):
    def __init__(self, message, code='unsupported', detail=''):
        super().__init__(message)
        self.code = code
        self.detail = detail

def fail(message, code='unsupported', detail=''):
    raise Error(message, code, detail)

def unattended(words):
    return any(word in ('/usr/bin/unattended-upgrade', '/usr/bin/unattended-upgrades') for word in words[:2])

def encoded(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()

def trusted_program(path):
    if not isinstance(path, str) or not path.startswith('/'):
        fail('A required server program is unavailable.')
    asked = path
    current = '/'
    for part in asked.split('/')[1:]:
        current = os.path.join(current, part)
        info = os.lstat(current)
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            fail('A required server program has unsafe ownership or permissions.')
    path = os.path.realpath(path)
    current = '/'
    parts = path.split('/')[1:]
    for index, part in enumerate(parts):
        current = os.path.join(current, part)
        info = os.stat(current, follow_symlinks=False)
        if info.st_uid != 0 or info.st_mode & 0o022:
            fail('A required server program has unsafe ownership or permissions.')
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            fail('A required server program path is unsafe.')
    if not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK):
        fail('A required server program is not executable.')
    return asked

def command(arguments, data=None, timeout=20):
    process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
    try:
        output, error = process.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        fail('A server command timed out.', 'timeout')
    if len(output) + len(error) > MAX_REQUEST:
        fail('A server command returned too much data.')
    return process.returncode, output, error

def printable(data, limit=600):
    value = data.decode('utf-8', 'replace') if isinstance(data, bytes) else str(data)
    return ''.join(ch if ch == '\n' or (ch.isprintable() and ch != '�') else ' ' for ch in value).strip()[-limit:]

def output_text(value):
    value = value.replace('\r\n', '\n').replace('\r', '\n')
    return ''.join(ch if ch in '\n\t' or (ch.isprintable() and ch != '\ufffd') else ' ' for ch in value)

def source_code():
    source = globals().get('__nito_source__')
    if not isinstance(source, str):
        with open(__file__, encoding='utf-8') as handle:
            source = handle.read()
    if len(source.encode('utf-8')) > 144 * 1024 - 8192:
        fail('The remote management helper is too large.')
    return source

def context():
    supplied = globals().get('__nito_context__')
    if supplied is not None:
        return supplied
    account = pwd.getpwuid(os.getuid())
    fields = os.environ.get('SSH_CONNECTION', '').split()
    port = int(fields[3]) if len(fields) == 4 and fields[3].isdigit() and 0 < int(fields[3]) < 65536 else 0
    return {'uid': account.pw_uid, 'user': account.pw_name, 'port': port, 'client': fields[0] if len(fields) == 4 else '',
            'server': fields[2] if len(fields) == 4 else '',
            'session': hashlib.sha256(' '.join(fields).encode()).hexdigest()[:16] if len(fields) == 4 else ''}

def privileged_wrapper(marker, login):
    source = source_code()
    try:
        import zlib
        packed = base64.b64encode(zlib.compress(source.encode('utf-8'), 9)).decode('ascii')
        modules, text = 'base64,os,sys,zlib', 'zlib.decompress(base64.b64decode(' + repr(packed) + ')).decode("utf-8")'
    except ImportError:
        modules, text = 'os,sys', repr(source)
    wrapper = ('import ' + modules + ';os.geteuid()==0 or sys.exit(127);sys.stdout.buffer.write(' + repr(marker)
               + ');sys.stdout.buffer.flush();__nito_source__=' + text + ';__nito_context__='
               + repr(login) + ';exec(compile(__nito_source__,"<nito-server-system>","exec"))')
    if len(wrapper.encode('utf-8')) > 122880:
        fail('The privileged helper argument is too large.')
    return wrapper

def elevate(request, login):
    sudo = next((trusted_program(path) for path in ('/usr/bin/sudo', '/bin/sudo', '/usr/local/bin/sudo') if os.path.exists(path)), None)
    doas = None if sudo else next((trusted_program(path) for path in ('/usr/bin/doas', '/bin/doas', '/usr/local/bin/doas') if os.path.exists(path)), None)
    if not sudo and not doas:
        fail('Root is needed for this: connect as root or with an account that may use sudo or doas.', 'no_sudo')
    python = trusted_program(sys.executable)
    password = request.pop('sudoPassword', None)
    if password is not None and (not isinstance(password, str) or len(password) > 1024 or any(ch in password for ch in '\r\n\x00')):
        fail('The sudo password is invalid.', 'denied')
    marker = ('NITO-ROOT-' + secrets.token_hex(16) + '\n').encode()
    wrapper = privileged_wrapper(marker, login)
    payload = encoded(request)

    def invoke(arguments, data):
        try:
            code, output, error = command(arguments, data, 75)
        except Error:
            fail('The server operation could not be completed safely.', 'uncertain')
        if output.startswith(marker):
            try:
                response = json.loads(output[len(marker):])
                if isinstance(response, dict) and isinstance(response.get('ok'), bool):
                    return response, b''
            except (ValueError, UnicodeError):
                pass
            fail('The server operation could not be completed safely.', 'uncertain')
        return None, error

    if doas:
        response, error = invoke([doas, '-n', '--', python, '-I', '-c', wrapper], payload)
        if response is None:
            fail('This server uses doas, which cannot receive a password from Nito. Allow this account in doas.conf with nopass, or connect as root.', 'denied')
        return response
    response, error = invoke([sudo, '-n', '--', python, '-I', '-c', wrapper], payload)
    if response is not None:
        return response
    if b'a password is required' not in error and b'interactive authentication is required' not in error:
        fail('Root is needed for this: connect as root or with an account that may use sudo or doas.', 'no_sudo')
    if password is None:
        fail('Administrator authentication is required before changes can be made.', 'needs_sudo')
    response, error = invoke([sudo, '-S', '-k', '-p', '', '--', python, '-I', '-c', wrapper],
                             password.encode('utf-8') + b'\n' + payload)
    password = None
    if response is not None:
        return response
    if any(words in error for words in (b'is not in the sudoers file', b'is not allowed to run sudo', b'may not run sudo')):
        fail('Root is needed for this: connect as root or with an account that may use sudo or doas.', 'no_sudo')
    fail('Administrator authentication or permission was denied.', 'denied')

def port_range(text):
    match = PORT.fullmatch(text) if isinstance(text, str) else None
    if not match:
        return None
    low, high = int(match.group(1)), int(match.group(2) or match.group(1))
    return (low, high) if 0 < low <= high < 65536 else None

class System:
    def __init__(self, login, root='/', run=command, trusted=trusted_program, programs=PROGRAM_DIRECTORIES, owner=0):
        self.login, self.root, self.run, self.trusted, self.programs, self.owner = login, root, run, trusted, programs, owner
        self.port = login.get('port', 0) if isinstance(login.get('port', 0), int) else 0
        self.session = login.get('session', '') if isinstance(login.get('session', ''), str) else ''
        try:
            self.client = ipaddress.ip_address(str(login.get('client', '')).split('%')[0])
        except ValueError:
            self.client = None
        self.tools = {}
        self.deadline = time.monotonic() + SWAP_SECONDS

    def path(self, name):
        return os.path.join(self.root, name.lstrip('/'))

    def tool(self, name):
        if name not in self.tools:
            found = next((os.path.join(folder, name) for folder in self.programs if os.path.exists(os.path.join(folder, name))), None)
            self.tools[name] = self.trusted(found) if found else None
        return self.tools[name]

    def need(self, name):
        path = self.tool(name)
        if not path:
            fail('A required server program is unavailable.', 'unsupported', name)
        return path

    def text(self, arguments, timeout=20):
        code, output, error = self.run(arguments, None, timeout)
        return code, output.decode('utf-8', 'replace'), error.decode('utf-8', 'replace')

    def working(self, arguments, accepted=(0,), timeout=20):
        code, output, error = self.text(arguments, timeout)
        if code not in accepted:
            fail('A required server program does not work on this server.', 'unsupported',
                 os.path.basename(arguments[0]) + ': ' + '\n'.join(printable(error or output, 4000).splitlines()[:3])[:300])
        return code, output

    def changed(self, arguments, timeout=60):
        code, output, error = self.text(arguments, timeout)
        if code != 0:
            fail('The server did not accept the change.', 'refused',
                 ' '.join([os.path.basename(arguments[0])] + list(arguments[1:]))[:200] + '\n' + printable(error or output))
        return output

    def release(self):
        values = {}
        try:
            with open(self.path('etc/os-release'), encoding='utf-8', errors='replace') as handle:
                for line in handle:
                    name, mark, value = line.strip().partition('=')
                    if mark:
                        values[name] = value.strip('"\'')
        except OSError:
            pass
        return values

    def sealed(self, state, *parts):
        state['snapshot'] = hashlib.sha256(encoded(parts)).hexdigest()
        return state

    def handle(self, request):
        topic = request.get('topic')
        if topic not in TOPICS:
            fail('The server management request is invalid.')
        state = getattr(self, topic + '_state')
        if request['op'] == 'inspect':
            return state(request)
        action = request.get('action')
        if not isinstance(action, dict) or not isinstance(action.get('kind'), str):
            fail('The server management request is invalid.')
        before = state(request)
        if topic != 'services' and request.get('snapshot') != before['snapshot']:
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
        getattr(self, topic + '_apply')(action, before)
        return state(request)

    def image_system(self):
        release = self.release()
        family = set((release.get('ID', '') + ' ' + release.get('ID_LIKE', '')).lower().split())
        return (bool(family.intersection(('opensuse-microos', 'sle-micro', 'opensuse-aeon', 'opensuse-kalpa')))
                or os.path.exists(self.path('run/ostree-booted'))
                or bool(os.statvfs(self.root).f_flag & getattr(os, 'ST_RDONLY', 1)))

    def package_manager(self):
        if self.image_system():
            fail('No supported package manager was found on this server.')
        return self.manager()

    def manager(self):
        release = self.release()
        family = (release.get('ID', '') + ' ' + release.get('ID_LIKE', '')).lower().split()
        tools = dict(MANAGERS)
        if os.path.exists(self.path('run/ostree-booted')):
            if not self.tool('rpm-ostree'):
                fail('No supported package manager was found on this server.')
            return 'rpm-ostree', self.tool('rpm-ostree')
        if self.image_system():
            if self.tool('zypper') and self.tool('transactional-update'):
                return 'zypper', self.tool('zypper')
            fail('No supported package manager was found on this server.')
        order = [name for name, tool in MANAGERS if any(word in family for word in FAMILIES.get(name, ()))] + [name for name, tool in MANAGERS]
        for name in order:
            if self.tool(tools[name]):
                return name, self.tool(tools[name])
        fail('No supported package manager was found on this server.')

    def pending(self, name, tool):
        packages, security = [], -1

        def add(package, installed, available, flagged=False):
            packages.append({'name': printable(package, 200), 'installed': printable(installed or '', 120),
                             'available': printable(available or '', 120), 'security': flagged})
        if name == 'apt':
            base = [tool, '-s', '-o', 'Debug::NoLocking=true']
            code, output, error = self.text(base + ['--with-new-pkgs', 'upgrade'], 60)
            self.plain_apt = code != 0 and 'with-new-pkgs' in error
            if code != 0:
                code, output = self.working(base + ['upgrade'], timeout=60)
            for line in output.splitlines():
                match = re.match(r'Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) ([^)]*)\)', line)
                if match:
                    add(match.group(1), match.group(2), match.group(3), 'security' in match.group(4).lower())
            security = sum(1 for item in packages if item['security'])
        elif name in ('dnf', 'yum', 'microdnf', 'tdnf'):
            quiet = [tool] if name == 'microdnf' else [tool, '-q']
            code, output, error = self.text(quiet[:1] + ['-C'] + quiet[1:] + ['check-update'], 60) if name in ('dnf', 'yum') else (1, '', '')
            if code not in (0, 100):
                code, output = self.working(quiet + ['check-update'], (0, 100), 70)
            rows = self.rpm_rows(output)
            marked = None
            if name in ('dnf', 'yum'):
                code, flagged, error = self.text([tool, '-C', '-q', 'check-update', '--security'], 60)
                marked = set(self.rpm_rows(flagged)) if code in (0, 100) else None
            versions = self.rpm_installed(list(rows))
            for key, version in rows.items():
                add(key, versions.get(key, ''), version, bool(marked and key in marked))
            security = sum(1 for item in packages if item['security']) if marked is not None else -1
        elif name == 'rpm-ostree':
            code, output = self.working([tool, 'upgrade', '--preview'], (0, 77), 70)
            for line in output.splitlines():
                match = re.fullmatch(r'\s+(\S+) (\S+) -> (\S+)', line)
                if match:
                    add(match.group(1), match.group(2), match.group(3))
            version = re.search(r'^\s*Version: (\S+)', output, re.M)
            if not packages and version and 'AvailableUpdate' in output:
                add('system image', '', version.group(1))
        elif name == 'zypper':
            code, output = self.working([tool, '--non-interactive', '--no-refresh', 'list-updates'], timeout=60)
            for line in output.splitlines():
                cells = [cell.strip() for cell in line.split('|')]
                if len(cells) >= 5 and cells[0] == 'v':
                    add(cells[2], cells[3], cells[4])
        elif name == 'pacman':
            checker = self.tool('checkupdates')
            code, output = self.working([checker], (0, 2), 70) if checker else self.working([tool, '-Qu'], (0, 1), 60)
            for line in output.splitlines():
                match = re.fullmatch(r'(\S+) (\S+) -> (\S+)(?: \[.*\])?', line.strip())
                if match:
                    add(match.group(1), match.group(2), match.group(3))
        elif name == 'apk':
            code, output = self.working([tool, 'upgrade', '--simulate'], timeout=60)
            for line in output.splitlines():
                match = re.match(r'\(\d+/\d+\) (?:Upgrading|Downgrading) (\S+) \((\S+) -> (\S+)\)', line) or re.match(r'\(\d+/\d+\) Installing (\S+) \(()(\S+)\)', line)
                if match:
                    add(match.group(1), match.group(2), match.group(3))
        elif name == 'xbps':
            code, output = self.working([tool, '-un'], timeout=60)
            for line in output.splitlines():
                cells = line.split()
                if len(cells) >= 2 and cells[1] in ('update', 'install') and '-' in cells[0]:
                    package, mark, version = cells[0].rpartition('-')
                    add(package, '', version)
        elif name == 'emerge':
            code, output = self.working([tool, '--pretend', '--update', '--deep', '--newuse', '--color=n', '--nospinner', '@world'], timeout=70)
            for line in output.splitlines():
                match = re.match(r'\[ebuild[^\]]*\] (\S+?)-(\d[^\s:]*)(?:::\S+)?(?: \[([^\]:\s]+)(?:::\S+)?\])?', line)
                if match:
                    add(match.group(1), match.group(3), match.group(2))
        else:
            code, output = self.working([tool, 'check-update'], (0, 1), 70)
            current, latest = re.search(r'Current OS version: (\S+)', output), re.search(r'Latest server version: (\S+)', output)
            if code == 0 and current and latest and current.group(1) != latest.group(1):
                add('Clear Linux OS', current.group(1), latest.group(1))
        return packages, security

    @staticmethod
    def rpm_rows(output):
        rows = {}
        for line in output.splitlines():
            cells = line.split()
            if line.startswith('Obsoleting'):
                break
            if len(cells) == 3 and '.' in cells[0] and not line[0].isspace() and cells[1][:1].isdigit():
                rows[cells[0]] = cells[1]
        return rows

    def rpm_installed(self, names):
        rpm = self.tool('rpm')
        if not rpm or not names:
            return {}
        code, output, error = self.text([rpm, '-q', '--qf', '%{NAME}.%{ARCH}\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\n', '--'] + names[:MAX_ROWS], 60)
        return dict(line.split('\t', 1) for line in output.splitlines() if '\t' in line)

    def reboot_needed(self, name, tool):
        if any(os.path.exists(self.path(item)) for item in ('run/reboot-required', 'var/run/reboot-required', 'run/reboot-needed')):
            return True
        kernel = os.uname().release
        if name in ('dnf', 'yum', 'microdnf', 'tdnf'):
            checker = self.tool('needs-restarting')
            if checker:
                return self.text([checker, '-r'], 40)[0] == 1
            if name == 'dnf' and self.text([tool, '-C', '-q', 'needs-restarting', '-r'], 40)[0] == 1:
                return True
            rpm = self.tool('rpm')
            listed = self.text([rpm, '-q', '--qf', '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n', 'kernel', 'kernel-core'], 40)[1] if rpm else ''
            newest = max((line.split() for line in listed.splitlines() if len(line.split()) == 2 and line.split()[0].isdigit()),
                         key=lambda cells: int(cells[0]), default=None)
            return bool(newest) and newest[1] != kernel
        if name == 'zypper':
            return self.text([tool, '--non-interactive', 'needs-rebooting'], 40)[0] == 102
        if name == 'rpm-ostree':
            listed = self.text([tool, 'status'], 40)[1].split('Deployments:')[-1].splitlines()
            deployments = [line.strip() for line in listed if line.strip() and len(line) - len(line.lstrip(' ●*')) <= 2]
            return bool(deployments) and not deployments[0].startswith(('●', '*'))
        if name != 'pacman':
            return False
        modules = [self.path('usr/lib/modules'), self.path('lib/modules')]
        return any(os.path.isdir(folder) for folder in modules) and not any(os.path.isdir(os.path.join(folder, kernel)) for folder in modules)

    def reboot_packages(self):
        names = []
        for item in ('run/reboot-required.pkgs', 'var/run/reboot-required.pkgs'):
            try:
                with open(self.path(item), encoding='utf-8', errors='replace') as handle:
                    for line in handle.read(8192).splitlines():
                        if line.strip() and printable(line, 80) not in names:
                            names.append(printable(line, 80))
            except OSError:
                continue
        return names[:8]

    def job_commands(self, name, tool):
        commands = self.all_commands(name, tool)
        if name in ('dnf', 'yum'):
            commands['security'] = commands['install'] + ['--security']
        elif name == 'zypper' and commands['install'][0] == tool and commands['install'][-1] == 'update':
            commands['security'] = [tool, '--non-interactive', 'patch', '--category', 'security']
        elif name == 'apt' and self.tool('unattended-upgrade'):
            commands['security'] = [self.tool('unattended-upgrade'), '-v']
        return commands

    def all_commands(self, name, tool):
        if name == 'apt':
            wait = ['-o', 'DPkg::Lock::Timeout=600'] if self.waits(name, tool) else []
            install = [tool, '-y'] + wait + ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold']
            return {'check': [tool] + wait + ['update'], 'install': install + ([] if getattr(self, 'plain_apt', False) else ['--with-new-pkgs']) + ['upgrade']}
        if name == 'dnf':
            return {'check': [tool, '-y', 'makecache', '--refresh'], 'install': [tool, '-y', 'upgrade']}
        if name == 'yum':
            return {'check': [tool, '-y', 'makecache'], 'install': [tool, '-y', 'update']}
        if name == 'microdnf':
            return {'check': [tool, 'makecache'], 'install': [tool, '-y', 'upgrade']}
        if name == 'tdnf':
            return {'check': [tool, 'makecache'], 'install': [tool, '-y', 'update']}
        if name == 'rpm-ostree':
            return {'install': [tool, 'upgrade']}
        if name == 'zypper':
            release = self.release()
            snapshots = self.tool('transactional-update')
            if snapshots:
                return {'check': [tool, '--non-interactive', 'refresh'], 'install': [snapshots, '--non-interactive', 'up']}
            rolling = 'tumbleweed' in release.get('ID', '') or 'slowroll' in release.get('ID', '')
            return {'check': [tool, '--non-interactive', 'refresh'], 'install': [tool, '--non-interactive', 'dup' if rolling else 'update']}
        if name == 'pacman':
            return {'install': [tool, '-Syu', '--noconfirm']}
        if name == 'apk':
            return {'check': [tool, '--wait', '3600', 'update'], 'install': [tool, '--wait', '3600', 'upgrade']}
        if name == 'xbps':
            return {'check': [tool, '-S'], 'install': [tool, '-Suy']}
        if name == 'emerge':
            return {'check': [tool, '--sync', '--quiet'],
                    'install': [tool, '--update', '--deep', '--newuse', '--ask=n', '--quiet-build=y', '--color=n', '--nospinner', '@world']}
        return {'install': [tool, 'update']}

    def job_folder(self, create=False, directory=None):
        folder = self.path(directory or JOB_DIRECTORY)
        if create:
            os.makedirs(folder, mode=0o700, exist_ok=True)
        try:
            info = os.stat(folder, follow_symlinks=False)
        except OSError:
            return None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o077:
            fail('The server operation could not be completed safely.', 'uncertain')
        return folder

    def job(self, request=None):
        folder = self.job_folder()
        if not folder:
            return None
        wanted = None
        if isinstance(request, dict) and request.get('op') == 'inspect' and 'logOffset' in request:
            offset, identity = request.get('logOffset'), request.get('logId', '')
            if (not isinstance(offset, int) or isinstance(offset, bool) or offset < 0 or offset > 1 << 40
                    or not isinstance(identity, str) or (identity and not LOG_ID.fullmatch(identity))):
                fail('The server management request is invalid.')
            wanted = (offset, identity)

        def read(name, limit=64):
            try:
                with open(os.path.join(folder, name), 'rb') as handle:
                    if limit < 0:
                        handle.seek(0, os.SEEK_END)
                        handle.seek(max(0, handle.tell() - 8192))
                    return handle.read(8192 if limit < 0 else limit)
            except OSError:
                return None
        kind, pid, code, unit = read('kind'), read('pid'), read('exit'), read('unit')
        if kind is None or kind.decode('ascii', 'replace').strip() not in ('check', 'install', 'security', 'package', 'install_automatic'):
            return None
        running = code is None and pid is None and time.time() - os.stat(os.path.join(folder, 'kind')).st_mtime < 15
        if code is None and pid is not None and pid.strip().isdigit():
            try:
                os.kill(int(pid), 0)
                running = True
            except OSError:
                running = False
        if code is None and not running and unit is not None and re.fullmatch(rb'nito-system-[0-9a-f]{8}', unit.strip()) and self.tool('systemctl'):
            running = self.text([self.tool('systemctl'), 'is-active', '--quiet', unit.decode('ascii').strip() + '.service'])[0] == 0
        if code is None and not running:
            code = read('exit')
        number = int(code) if code is not None and code.strip().lstrip(b'-').isdigit() else (None if running else -1)
        result = {'kind': kind.decode('ascii').strip(), 'running': running, 'exit': number, 'log': printable(read('log', -1) or b'', 6000)}
        stamp = os.stat(os.path.join(folder, 'kind'))
        result['elapsed'] = max(0, int(time.time() - stamp.st_mtime))
        activity = read('apt-activity', 1024)
        if activity:
            try:
                current = json.loads(activity)
                if isinstance(current, dict) and current.pop('generation', None) == stamp.st_mtime_ns:
                    result['activity'] = current
            except ValueError:
                pass
        if running and 'activity' not in result:
            waiting = self.waiting(folder, int(pid) if pid is not None and pid.strip().isdigit() else 0)
            if waiting and waiting.get('asked'):
                result['activity'] = dict(waiting, phase='wait')
            elif waiting and result['kind'] != 'check':
                result['waiting'] = waiting
        if wanted is not None:
            result['output'] = self.update_log(folder, wanted[0], wanted[1], running)
        return result

    def update_log(self, folder, offset, identity, running):
        try:
            started = os.stat(os.path.join(folder, 'kind'), follow_symlinks=False).st_mtime_ns
            handle = os.open(os.path.join(folder, 'log'), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                info = os.fstat(handle)
                current = '%d:%d:%d' % (info.st_dev, info.st_ino, started)
                offset = offset if identity == current and offset <= info.st_size and stat.S_ISREG(info.st_mode) else 0
                data = os.pread(handle, LOG_PART + 1, offset) if stat.S_ISREG(info.st_mode) else None
            finally:
                os.close(handle)
        except OSError:
            data = None
        if data is None:
            return {'id': '', 'offset': 0, 'next': 0, 'more': False, 'text': ''}
        more, data = len(data) > LOG_PART, data[:LOG_PART]
        decoder = codecs.getincrementaldecoder('utf-8')('replace')
        text = decoder.decode(data, not running and not more)
        used = len(data) - len(decoder.getstate()[0])
        if (running or more) and text.endswith('\r'):
            text, used = text[:-1], used - 1
        return {'id': current, 'offset': offset, 'next': offset + used, 'more': more, 'text': output_text(text)}

    def apt_periodic_command(self, arguments):
        if not os.path.isfile(self.path('usr/lib/apt/apt.systemd.daily')):
            return arguments
        code, output, _ = self.text([self.need('apt-config'), 'shell', 'StateDir', 'Dir::State/d'])
        fields = shlex.split(output)
        if code or len(fields) != 1 or not fields[0].startswith('StateDir=/'):
            fail('The server operation could not be completed safely.', 'uncertain')
        folder = self.root
        for part in fields[0][len('StateDir='):].split('/'):
            if not part:
                continue
            if part in ('.', '..'):
                fail('The server operation could not be completed safely.', 'uncertain')
            folder = os.path.join(folder, part)
            info = os.lstat(folder)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022:
                fail('The server operation could not be completed safely.', 'uncertain')
        lock = os.path.join(folder, 'daily_lock')
        try:
            info = os.lstat(lock)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022 or info.st_nlink != 1:
                fail('The server operation could not be completed safely.', 'uncertain')
        jobdir = self.job_folder(True)
        worker = os.path.join(jobdir, 'apt-worker.py')
        fd = os.open(worker, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(source_code())
        launcher = ("import os,runpy,sys;g=runpy.run_path(sys.argv[1],run_name='nito_apt');"
                    "sys.exit(g['System']({},owner=os.geteuid()).run_apt(os.path.dirname(sys.argv[1]),sys.argv[2],sys.argv[3:]))")
        return [self.trusted(sys.executable), '-I', '-c', launcher, worker, lock] + arguments

    def apt_blocker(self, mine=0):
        for path in ('var/lib/dpkg/lock-frontend', 'var/lib/dpkg/lock', 'var/lib/apt/lists/lock', 'var/cache/apt/archives/lock'):
            pid = self.lock_owner(path, exact=True)
            if pid and not self.started_by(pid, mine):
                name, words = self.process(pid)
                automatic = unattended(words) and self.periodic_upgrade(pid)
                return {'program': 'unattended-upgrade' if automatic else printable(name, 40), 'pid': pid, 'automatic': automatic}
        return None

    def run_apt(self, folder, lock, arguments):
        generation = os.stat(os.path.join(folder, 'kind')).st_mtime_ns
        previous = None
        def report(phase, blocker):
            nonlocal previous
            info = dict(blocker, phase=phase, generation=generation)
            if previous == info:
                return
            path = os.path.join(folder, 'apt-activity')
            with open(path + '.tmp', 'wb') as stream:
                stream.write(encoded(info))
            os.replace(path + '.tmp', path)
            action = info.get('hookAction')
            if action in ('term', 'kill') and (not previous or previous.get('hookAction') != action):
                print('APT: %s systemctl (PID %d)' % ('SIGTERM' if action == 'term' else 'SIGKILL', info['hookPid']), flush=True)
            previous = info

        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, 'r+b') as daily:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != self.owner or info.st_mode & 0o022:
                return 1
            deadline = time.monotonic() + APT_WAIT_SECONDS
            acquired = False
            while True:
                if not acquired:
                    try:
                        fcntl.flock(daily, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                    except BlockingIOError:
                        pass
                blocker = self.apt_blocker()
                if acquired and not blocker:
                    break
                if blocker and blocker['automatic']:
                    self.make_room(blocker)
                report('wait', blocker or {'program': 'APT daily_lock', 'pid': self.lock_owner(lock, exact=True)})
                if time.monotonic() >= deadline:
                    print('APT: %s (PID %d)' % (previous['program'], previous['pid']), flush=True)
                    return 75
                time.sleep(1 if previous.get('hookPid') else 2)
            child = subprocess.Popen(arguments, close_fds=True)
            current = {'program': os.path.basename(arguments[0]), 'pid': child.pid}
            report('run', current)
            while True:
                try:
                    code = child.wait(timeout=1 if previous.get('hookPid') else 3)
                    return code if code >= 0 else 128 - code
                except subprocess.TimeoutExpired:
                    blocker = self.apt_blocker(child.pid)
                    if blocker and blocker['automatic']:
                        self.make_room(blocker)
                    active = self.lock_owner('var/lib/dpkg/lock-frontend', exact=True)
                    running = {'program': self.process(active)[0], 'pid': active} if active and self.started_by(active, child.pid) else current
                    report('wait' if blocker else 'run', blocker or running)

    def package_job(self, manager, kind, arguments, holder=None):
        folder = self.job_folder(True)
        with open(os.path.join(folder, 'package-start'), 'a') as gate:
            try:
                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fail('An update is already running on this server.', 'refused')
            if (self.job() or {}).get('running'):
                fail('An update is already running on this server.', 'refused')
            if manager != 'apt':
                return self.start_job(kind, arguments, holder)
            guarded = self.apt_periodic_command(arguments)
            supervised = guarded is not arguments
            arguments = guarded
            if holder is None:
                active = self.holder('apt')
                if active and active['automatic']:
                    holder = active
            if holder and (supervised or (kind != 'security' and self.waits('apt', self.need('apt-get')))):
                holder = dict(holder, native_wait=True)
            if holder:
                self.start_job(kind, arguments, holder)
            else:
                self.start_job(kind, arguments)

    def start_job(self, kind, arguments, holder=None):
        folder = self.job_folder(True)
        for name in ('kind', 'pid', 'exit', 'exit.tmp', 'log', 'unit', 'run.sh', 'firewalld-new', 'waiting', 'asked', 'apt-activity', 'apt-activity.tmp'):
            try:
                os.unlink(os.path.join(folder, name))
            except FileNotFoundError:
                pass
        with open(os.path.join(folder, 'kind'), 'w', encoding='ascii') as handle:
            handle.write(kind + '\n')
        wrapper = os.path.join(folder, 'run.sh')
        with open(wrapper, 'w', encoding='ascii') as handle:
            handle.write('d=$1; shift; echo $$ >"$d/pid"\n'
                         'n=0\n'
                         'while [ $n -lt 1800 ] && { { [ -n "$NITO_WAIT_PID" ] && kill -0 "$NITO_WAIT_PID" 2>/dev/null; }'
                         ' || { [ -n "$NITO_WAIT_FILE" ] && [ -e "$NITO_WAIT_FILE" ]; }; }; do sleep 2; n=$((n+1)); done\n'
                         '"$@" >"$d/log" 2>&1 </dev/null; echo $? >"$d/exit.tmp"; mv "$d/exit.tmp" "$d/exit"\n')
        os.chmod(wrapper, 0o700)
        if holder:
            if not holder.get('native_wait'):
                with open(os.path.join(folder, 'waiting'), 'w', encoding='utf-8') as handle:
                    handle.write('%d %d %s\n' % (holder['pid'], 1 if holder['automatic'] else 0, holder['program']))
            self.make_room(holder)
        launch = [self.need('sh'), wrapper, folder] + arguments
        if any('$' in word or '%' in word for word in launch):
            fail('The server operation could not be completed safely.', 'uncertain')
        environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'HOME': '/root', 'DEBIAN_FRONTEND': 'noninteractive',
                       'APT_LISTCHANGES_FRONTEND': 'none', 'UCF_FORCE_CONFFOLD': '1', 'PAGER': 'cat', 'SYSTEMD_PAGER': 'cat', 'TERM': 'dumb',
                       'ZYPP_LOCK_TIMEOUT': '3600'}
        if holder and holder['pid'] and not holder.get('native_wait'):
            environment['NITO_WAIT_PID'] = str(holder['pid'])
        if holder and holder.get('file'):
            environment['NITO_WAIT_FILE'] = holder['file']
        runner = self.tool('systemd-run') if os.path.isdir(self.path('run/systemd/system')) else None
        if runner:
            name = 'nito-system-' + secrets.token_hex(4)
            unit = [runner, '--quiet', '--collect', '--unit', name]
            code, output, error = self.text(unit + ['--setenv=' + key + '=' + value for key, value in environment.items()] + launch, 30)
            if code == 0:
                with open(os.path.join(folder, 'unit'), 'w', encoding='ascii') as handle:
                    handle.write(name + '\n')
                return
        self.spawn(launch, environment)

    @staticmethod
    def spawn(launch, environment):
        subprocess.Popen(launch, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True, start_new_session=True, env=environment)

    def guard(self, undo):
        folder = self.job_folder(True)
        marker, script = os.path.join(folder, 'firewall-guard'), os.path.join(folder, 'firewall-guard.sh')
        content = secrets.token_hex(8) + '-' + self.session
        lines = ['sleep %d' % GUARD_SECONDS, '[ "$(cat "$1" 2>/dev/null)" = "$2" ] || exit 0', 'rm -f "$1"', 'n=0', 'while [ $n -lt 3 ]; do', 'ok=1']
        lines += [' '.join(shlex.quote(word) for word in command) + ' || ok=0' for command in undo]
        lines += ['[ $ok = 1 ] && { echo 1 >"$1-undone"; exit 0; }', 'n=$((n+1))', 'sleep 5', 'done', 'exit 1']
        for name in (marker, marker + '-undone'):
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass
        with open(script, 'w', encoding='ascii') as handle:
            handle.write('\n'.join(lines) + '\n')
        os.chmod(script, 0o700)
        launch = [self.need('sh'), script, marker, content]
        if any('$' in word or '%' in word for word in launch):
            fail('The server operation could not be completed safely.', 'uncertain')
        with open(marker, 'w', encoding='ascii') as handle:
            handle.write(content)
        os.chmod(marker, 0o600)
        environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'}
        runner = self.tool('systemd-run') if os.path.isdir(self.path('run/systemd/system')) else None
        if not runner or self.text([runner, '--quiet', '--collect', '--unit', 'nito-firewall-guard-' + content[:8]] + launch, 30)[0] != 0:
            self.spawn(launch, environment)

    def guard_state(self, confirm):
        result = {'guard': 0, 'undone': False}
        folder = self.job_folder()
        if not folder:
            return result
        marker = os.path.join(folder, 'firewall-guard')
        try:
            with open(marker, encoding='ascii', errors='replace') as handle:
                content = handle.read(200).strip()
        except OSError:
            content = ''
        if content:
            if confirm and self.session and content.rpartition('-')[2] != self.session:
                os.unlink(marker)
            else:
                result['guard'] = GUARD_SECONDS
        if os.path.exists(marker + '-undone'):
            result['undone'] = True
            if confirm:
                os.unlink(marker + '-undone')
        return result

    def locked(self, name):
        try:
            with open(self.path(name), 'ab') as handle:
                fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.lockf(handle, fcntl.LOCK_UN)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return False

    def manager_busy(self, name):
        names = BUSY_PROGRAMS.get(name, ())
        for entry in sorted(glob.glob(self.path('proc/[0-9]*/comm'))):
            try:
                with open(entry, encoding='ascii', errors='replace') as handle:
                    program = handle.read().strip()
            except OSError:
                continue
            if program in names:
                return '%s (%s)' % (program, entry.split('/')[-2])
        if name == 'apt' and (self.locked('var/lib/dpkg/lock-frontend') or self.locked('var/lib/dpkg/lock')):
            return 'dpkg lock'
        if name == 'apk' and os.path.exists(self.path('lib/apk/db/lock')) and self.locked('lib/apk/db/lock'):
            return 'apk lock'
        if name == 'pacman' and os.path.exists(self.path('var/lib/pacman/db.lck')):
            return 'pacman lock'
        return ''

    def lock_owner(self, name, exact=False):
        try:
            info = os.stat(self.path(name))
            with open(self.path('proc/locks'), encoding='ascii', errors='replace') as handle:
                lines = [line.split() for line in handle.read(1 << 20).splitlines()]
        except OSError:
            return 0
        device = '%02x:%02x:%d' % (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
        held = [words for words in lines if len(words) >= 6 and words[1] != '->' and words[3] == 'WRITE' and words[4].isdigit()]
        for match_inode in ((False,) if exact else (False, True)):
            for words in held:
                if (words[5] == device or (match_inode and words[5].rsplit(':', 1)[-1] == str(info.st_ino))) and int(words[4]) > 1:
                    return int(words[4])
        return 0

    def process(self, pid):
        try:
            with open(self.path('proc/%d/comm' % pid), encoding='ascii', errors='replace') as handle:
                name = handle.read(64).strip()
            with open(self.path('proc/%d/cmdline' % pid), 'rb') as handle:
                words = [word.decode('utf-8', 'replace') for word in handle.read(4096).split(b'\0') if word]
        except OSError:
            return '', []
        return name, words

    def started_by(self, pid, ancestor):
        for step in range(64):
            if pid <= 1 or not ancestor:
                return False
            if pid == ancestor:
                return True
            try:
                with open(self.path('proc/%d/stat' % pid), encoding='ascii', errors='replace') as handle:
                    pid = int(handle.read(1024).rsplit(')', 1)[-1].split()[1])
            except (OSError, ValueError, IndexError):
                return False
        return False

    def holder(self, name, mine=0):
        found = 0
        if name == 'apt':
            for lock in ('var/lib/dpkg/lock-frontend', 'var/lib/dpkg/lock'):
                owner = self.lock_owner(lock)
                if owner and not self.started_by(owner, mine):
                    found = owner
                    break
        if not found:
            for entry in sorted(glob.glob(self.path('proc/[0-9]*/comm'))):
                try:
                    with open(entry, encoding='ascii', errors='replace') as handle:
                        program = handle.read(64).strip()
                except OSError:
                    continue
                number = entry.split('/')[-2]
                if program in BUSY_PROGRAMS.get(name, ()) and number.isdigit() and not self.started_by(int(number), mine):
                    found = int(number)
                    break
        result = None
        if found:
            program, words = self.process(found)
            automatic = name == 'apt' and unattended(words) and self.periodic_upgrade(found)
            result = {'pid': found, 'program': 'unattended-upgrade' if automatic else printable(program, 40) or name, 'automatic': automatic}
        if name == 'pacman' and os.path.exists(self.path('var/lib/pacman/db.lck')):
            result = result or {'pid': 0, 'program': 'pacman', 'automatic': False}
            result['file'] = self.path('var/lib/pacman/db.lck')
        return result

    def package_unit(self, pid):
        try:
            with open(self.path('proc/%d/cgroup' % pid), encoding='ascii', errors='replace') as groups:
                for line in groups:
                    unit = re.search(r':/system\.slice/([A-Za-z0-9_][A-Za-z0-9_.@:-]{0,80}\.service)$', line.rstrip())
                    if unit:
                        return unit.group(1)
        except OSError:
            pass
        return ''

    def periodic_upgrade(self, pid):
        try:
            if os.stat(self.path('proc/%d' % pid)).st_uid != self.owner:
                return False
        except OSError:
            return False
        unit = self.package_unit(pid)
        if unit in ('apt-daily.service', 'apt-daily-upgrade.service'):
            return True
        if unit and not unit.startswith('nito-system-') and self.tool('systemctl'):
            try:
                code, main, _ = self.text([self.tool('systemctl'), 'show', '-p', 'MainPID', '--value', unit], 3)
                if code == 0 and main.strip() == str(pid):
                    return True
            except Error:
                pass
        for _ in range(64):
            if pid <= 1:
                break
            _, words = self.process(pid)
            if '/usr/lib/apt/apt.systemd.daily' in words[:2]:
                return True
            try:
                with open(self.path('proc/%d/stat' % pid), encoding='ascii', errors='replace') as handle:
                    pid = int(handle.read(1024).rsplit(')', 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                break
        return False

    def restart_client(self, updater):
        stack = [(updater, 'updater')]
        visited, clients = set(), []
        while stack:
            parent, role = stack.pop()
            if parent in visited or len(visited) >= 48:
                return 0
            visited.add(parent)
            tasks = glob.glob(self.path('proc/%d/task/*/children' % parent))
            if not tasks or len(tasks) > 128:
                return 0
            for task in tasks:
                with open(task, encoding='ascii') as handle:
                    children = handle.read(4096).split()
                for child in map(int, children):
                    proc = self.path('proc/%d' % child)
                    if os.stat(proc).st_uid != self.owner:
                        return 0
                    name, words = self.process(child)
                    executable = os.path.realpath(os.path.join(proc, 'exe'))
                    if role == 'updater' and unattended(words) and os.path.samefile(executable, self.path('proc/%d/exe' % updater)):
                        next_role = 'updater'
                    elif role == 'updater' and name in ('sh', 'dash', 'bash') and os.path.samefile(executable, self.need(name)):
                        next_role = 'shell'
                    elif role in ('updater', 'shell') and '/usr/sbin/needrestart' in words[:2] and os.path.samefile(executable, self.need('perl')):
                        next_role = 'needrestart'
                    elif role == 'needrestart' and name == 'systemctl' and os.path.samefile(executable, self.need('systemctl')):
                        next_role = 'systemctl'
                        clients.append(child)
                    else:
                        return 0
                    stack.append((child, next_role))
        return clients[0] if len(clients) == 1 else 0

    def process_start(self, pid):
        with open(self.path('proc/%d/stat' % pid), encoding='ascii', errors='replace') as handle:
            return int(handle.read(4096).rsplit(')', 1)[1].split()[19])

    def stop_restart_client(self, updater, client, started, sig):
        if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal') or not self.periodic_upgrade(updater):
            return False
        fd = os.pidfd_open(client)
        try:
            backend = os.open(self.path('var/lib/dpkg/lock'), os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(backend, 'r+b') as guard:
                fcntl.lockf(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if (self.lock_owner('var/lib/dpkg/lock-frontend', exact=True) != updater
                        or not unattended(self.process(updater)[1])
                        or self.process_start(client) != started or self.restart_client(updater) != client):
                    return False
                signal.pidfd_send_signal(fd, sig)
                return True
        finally:
            os.close(fd)

    def make_room(self, holder):
        if not holder or not holder['automatic'] or holder['pid'] <= 1:
            return False
        pid = holder['pid']
        try:
            holder['service'] = self.package_unit(pid)
            identity = '%d %d' % (pid, self.process_start(pid))
            marker = os.path.join(self.job_folder(True, 'run/nito-system'), 'apt-yield')
            fd = os.open(marker, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'r+', encoding='ascii') as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                old = handle.read(512)
                lines = old.splitlines()
                if not lines or lines[0] != identity:
                    if not self.ask(pid):
                        return False
                    lines = [identity]
                    old = identity + '\n'
                    handle.seek(0)
                    handle.write(old)
                    handle.truncate()
                    handle.flush()
                client = self.restart_client(pid)
                if client:
                    started = self.process_start(client)
                    holder['hookPid'] = client
                    token = '%d:%d' % (client, started)
                    now = time.monotonic()
                    last = lines[1].split() if len(lines) > 1 else []
                    since, action = (float(last[1]), last[2]) if len(last) == 3 and last[0] == token else (now, 'wait')
                    sig = signal.SIGTERM if action == 'wait' and now - since >= APT_HOOK_GRACE else None
                    if action == 'term' and now - since >= APT_HOOK_FORCE:
                        sig = signal.SIGKILL
                    if sig and self.stop_restart_client(pid, client, started, sig):
                        since, action = now, 'term' if sig == signal.SIGTERM else 'kill'
                    holder['hookAction'] = action
                    if action == 'wait':
                        holder['termIn'] = max(0, math.ceil(since + APT_HOOK_GRACE - now))
                    if action != 'kill':
                        delay = APT_HOOK_FORCE + (APT_HOOK_GRACE if action == 'wait' else 0)
                        holder['killIn'] = max(0, math.ceil(since + delay - now))
                    lines = [identity, '%s %s %s' % (token, since, action)]
                else:
                    lines = [identity]
                data = '\n'.join(lines) + '\n'
                if data != old:
                    handle.seek(0)
                    handle.write(data)
                    handle.truncate()
        except BlockingIOError:
            holder['hookAction'] = 'busy'
            return False
        except (OSError, ValueError, IndexError, Error):
            return False
        return True

    def ask(self, pid):
        if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
            return False
        fd = os.pidfd_open(pid)
        try:
            _, words = self.process(pid)
            if (not unattended(words) or not self.periodic_upgrade(pid)
                    or self.lock_owner('var/lib/dpkg/lock-frontend', exact=True) != pid
                    or not os.path.samefile(self.path('proc/%d/exe' % pid), self.need('python3'))):
                return False
            with open(self.path('proc/%d/status' % pid), encoding='ascii') as handle:
                caught = re.search(r'(?m)^SigCgt:\s*([a-fA-F0-9]+)$', handle.read(8192))
            if not caught or not int(caught.group(1), 16) & (1 << (signal.SIGTERM - 1)):
                return False
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            return True
        finally:
            os.close(fd)

    def waiting(self, folder, mine):
        holder = None
        try:
            with open(os.path.join(folder, 'waiting'), encoding='utf-8', errors='replace') as handle:
                words = handle.read(256).split(None, 2)
            if len(words) == 3 and words[0].isdigit() and words[1] in ('0', '1'):
                pid = int(words[0])
                if pid and self.process(pid)[0]:
                    holder = {'pid': pid, 'program': printable(words[2], 40), 'automatic': words[1] == '1'}
                elif not pid and os.path.exists(self.path('var/lib/pacman/db.lck')):
                    holder = {'pid': 0, 'program': printable(words[2], 40), 'automatic': False}
        except OSError:
            pass
        if not holder:
            try:
                name = self.manager()[0]
            except Error:
                return None
            holder = self.holder(name, mine) if name == 'apt' and mine else None
            if holder and self.lock_owner('var/lib/dpkg/lock-frontend') != holder['pid'] and self.lock_owner('var/lib/dpkg/lock') != holder['pid']:
                holder = None
        if not holder:
            return None
        if holder['automatic']:
            self.make_room(holder)
            return dict(holder, asked=True)
        return {'program': holder['program'], 'pid': holder['pid'], 'asked': False}

    def waits(self, name, tool):
        if name == 'apt':
            version = re.search(r'apt (\d+)\.(\d+)(?:\.(\d+))?', self.text([tool, '--version'])[1])
            return bool(version) and tuple(int(part or 0) for part in version.groups()) >= (1, 9, 11)
        return name in ('dnf', 'yum', 'zypper', 'apk')

    def updates_state(self, request=None):
        name, tool = self.manager()
        job = self.job(request)
        state = {'ok': True, 'topic': 'updates', 'manager': name, 'system': printable(self.release().get('PRETTY_NAME', ''), 120),
                 'job': job, 'can_check': 'check' in self.job_commands(name, tool), 'can_security': 'security' in self.job_commands(name, tool), 'packages': [], 'count': 0, 'security': -1, 'reboot': False, 'reboot_packages': []}
        if (job and not job['running'] and job['exit'] == -1 and (name != 'apt' or job['elapsed'] < APT_WAIT_SECONDS)
                and self.manager_busy(name)):
            job['running'], job['exit'] = True, None
        if job and job['running']:
            return self.sealed(state, name, 'running')
        packages, security = self.pending(name, tool)
        packages.sort(key=lambda item: (not item['security'], item['name']))
        state.update({'packages': packages[:MAX_ROWS], 'count': len(packages), 'security': security, 'reboot': self.reboot_needed(name, tool)})
        state['reboot_packages'] = self.reboot_packages() if state['reboot'] else []
        return self.sealed(state, name, 'idle', [[item['name'], item['available']] for item in packages])

    def updates_apply(self, action, before):
        name, tool = self.manager()
        commands = self.job_commands(name, tool)
        kind = action['kind']
        if kind not in commands:
            fail('The server management request is invalid.')
        if before['job'] and before['job']['running']:
            fail('An update is already running on this server.', 'refused')
        holder = self.holder(name) if kind != 'check' else None
        busy = self.manager_busy(name)
        if busy and not holder and kind != 'check' and not self.waits(name, tool):
            fail('The package manager is busy on this server. Try again later.', 'refused', busy)
        if kind in ('install', 'security'):
            if not before['count'] or (kind == 'security' and before['security'] < 1):
                fail('The server management request is invalid.')
            for folder in ('var', 'usr', ''):
                space = os.statvfs(self.path(folder))
                if not space.f_flag & os.ST_RDONLY and space.f_bavail * space.f_frsize < 256 * 1024 * 1024:
                    fail('The package manager reported a problem; nothing was changed.', 'refused', 'Less than 256 MiB free on /' + folder)
        self.package_job(name, kind, commands[kind], holder)

    def firewall_kind(self):
        ufw, firewalld = self.tool('ufw'), self.tool('firewall-cmd')
        active_ufw = bool(ufw) and self.working([ufw, 'status'])[1].lower().startswith('status: active')
        running = bool(firewalld) and self.text([firewalld, '--state'])[0] == 0
        if active_ufw or (ufw and not running):
            return 'ufw', active_ufw
        if firewalld:
            return 'firewalld', running
        for kind in ('nftables', 'iptables'):
            if self.raw_rules(kind)[1]:
                return kind, True
        return 'none', False

    def raw_rules(self, kind):
        rules = []
        if kind == 'nftables':
            if self.tool('nft'):
                code, output, error = self.text([self.tool('nft'), 'list', 'ruleset'])
                rules = [line.rstrip() for line in output.splitlines() if line.strip()] if code == 0 else []
            return rules, bool(rules)
        for name in ('iptables', 'ip6tables'):
            if self.tool(name):
                code, output, error = self.text([self.tool(name), '-S'])
                rules += [name + ' ' + line.strip() for line in output.splitlines() if line.strip()] if code == 0 else []
        return rules, any(re.match(r'ip6?tables -A ', rule) or re.fullmatch(r'ip6?tables -P \S+ (?!ACCEPT)\S+', rule) for rule in rules)

    def firewall_package(self):
        try:
            name, tool = self.package_manager()
        except Error:
            return None
        package = FIREWALL_PACKAGES.get(name)
        if not package:
            return None
        if name == 'apt':
            wait = ['-o', 'DPkg::Lock::Timeout=600'] if self.waits(name, tool) else []
            return name, package, [tool, '-y'] + wait + ['install', package]
        commands = {'zypper': [tool, '--non-interactive', 'install', package], 'pacman': [tool, '-S', '--noconfirm', '--needed', package],
                    'apk': [tool, '--wait', '3600', 'add', package], 'xbps': [tool, '-S', '-y', package],
                    'emerge': [tool, '--ask=n', '--quiet-build=y', '--color=n', '--nospinner', package]}
        return name, package, commands.get(name, [tool, '-y', 'install', package])

    def reaches(self, source):
        if source in ('any', 'anywhere', '0.0.0.0/0', '::/0'):
            return True
        try:
            network = ipaddress.ip_network(source, strict=False)
        except ValueError:
            return False
        client = self.client
        if client is not None and client.version == 6 and client.ipv4_mapped is not None and network.version == 4:
            client = client.ipv4_mapped
        return client is not None and client.version == network.version and client in network

    def replies(self, kind, rule):
        if not self.port:
            return False
        if kind == 'ufw':
            words = rule.split()
            return (words[:1] == ['allow'] and 'out' in words[1:3] and 'udp' not in words
                    and re.search(r'\bfrom any port %d\b' % self.port, rule) is not None
                    and not re.search(r'\bto (?!any\b)\S+', rule))
        return rule == 'out source-port %d/tcp' % self.port

    def connection_route(self):
        if not hasattr(self, 'route_cache'):
            device = None
            ip = self.tool('ip')
            if ip and self.client is not None:
                code, output, error = self.text([ip, '-o', 'route', 'get', str(self.client)])
                device = re.search(r'\bdev\s+([A-Za-z0-9_.:@-]{1,32})', output) if code == 0 else None
            try:
                address = ipaddress.ip_address(str(self.login.get('server', '')).split('%')[0])
            except ValueError:
                address = None
            self.route_cache = (device.group(1).split('@')[0] if device else None, address)
        return self.route_cache

    def addressed(self, destination):
        if destination in ('any', 'anywhere', '0.0.0.0/0', '::/0'):
            return True
        server = self.connection_route()[1]
        try:
            network = ipaddress.ip_network(destination, strict=False)
        except ValueError:
            return False
        if server is not None and server.version == 6 and server.ipv4_mapped is not None and network.version == 4:
            server = server.ipv4_mapped
        return server is not None and server.version == network.version and server in network

    def covers(self, kind, rule):
        port = self.port
        if not port:
            return False
        if kind == 'ufw':
            try:
                words = shlex.split(rule)
            except ValueError:
                return False
            if not words or words[0] not in ('allow', 'limit'):
                return False
            interfaces = [words[index + 1] for index, word in enumerate(words[:-1]) if word == 'on']
            if 'on' in words[-1:] or any(name != self.connection_route()[0] for name in interfaces):
                return False
            if 'to' in words[-1:] or any(not self.addressed(words[index + 1]) for index, word in enumerate(words[:-1]) if word == 'to'):
                return False
            if 'proto' in words and words[words.index('proto') + 1:][:1] != ['tcp']:
                return False
            sources = [words[index + 1] for index, word in enumerate(words[:-1]) if word == 'from']
            if any(not self.reaches(source) for source in sources) or 'out' in words[1:3]:
                return False
            for index, word in enumerate(words):
                if word == 'app':
                    side = next((item for item in reversed(words[:index]) if item in ('from', 'to')), None)
                    return side == 'to' and words[index + 1:][:1] in (['OpenSSH'], ['ssh']) and port == 22
            specs = [words[index + 1] for index, word in enumerate(words[:-1]) if word == 'port']
            if any(word == 'port' and words[index - 2:index - 1] == ['from'] for index, word in enumerate(words)):
                return False
            if not specs and sources:
                return True
            if not specs:
                specs = [word for word in words[1:] if word not in ('in', 'log', 'log-all')][:1]
            for spec in specs:
                name, mark, protocol = spec.partition('/')
                if protocol and protocol != 'tcp':
                    continue
                if name.lower() in ('ssh', 'openssh') and port == 22:
                    return True
                for part in name.split(','):
                    span = port_range(part)
                    if span and span[0] <= port <= span[1]:
                        return True
            return False
        if rule == 'service ssh':
            return port == 22
        if rule.startswith('port '):
            name, mark, protocol = rule[5:].partition('/')
            span = port_range(name)
            return protocol == 'tcp' and bool(span) and span[0] <= port <= span[1]
        if rule.startswith('rich '):
            source = re.search(r'source (NOT )?address="([^"]+)"', rule)
            if source and (source.group(1) or not self.reaches(source.group(2))):
                return False
            family = re.search(r'\bfamily="(ipv4|ipv6)"', rule)
            client = self.client
            if client is not None and client.version == 6 and client.ipv4_mapped is not None:
                client = client.ipv4_mapped
            if family and (client is None or client.version != int(family.group(1)[-1])):
                return False
            destination = re.search(r'destination (NOT )?address="([^"]+)"', rule)
            if destination and (destination.group(1) or not self.addressed(destination.group(2))):
                return False
            if not re.search(r'(?:^|\s)accept(?:\s|$)', rule):
                return False
            if re.search(r'(?:^|\s)service name="ssh"', rule):
                return port == 22
            element = re.search(r'(?:^|\s)port port="([0-9]{1,5}(?:-[0-9]{1,5})?)" protocol="([a-z]+)"', rule)
            if not element:
                return re.search(r'(?:^|\s)protocol value="tcp"', rule) is not None
            span = port_range(element.group(1))
            return element.group(2) == 'tcp' and bool(span) and span[0] <= port <= span[1]
        return False

    def directions(self, kind, rules):
        if kind == 'ufw':
            return ['out' if 'out' in rule.split()[1:3] else 'in' for rule in rules]
        if kind == 'iptables':
            chains = [re.match(r'ip6?tables -[AP] (\S+)', rule) for rule in rules]
            return [{'OUTPUT': 'out', 'INPUT': 'in', 'FORWARD': 'in'}.get(chain.group(1), 'both') if chain else 'both' for chain in chains]
        if kind != 'nftables':
            return ['out' if rule.startswith('out ') else 'in' for rule in rules]
        result, start = ['both'] * len(rules), None
        for index, rule in enumerate(rules):
            if re.match(r'\s*chain \S+ \{', rule):
                start = index
            elif start is not None and rule.strip() == '}':
                hook = re.search(r'hook (\w+)', ' '.join(rules[start:index]))
                side = {'output': 'out', 'postrouting': 'out', 'input': 'in', 'forward': 'in', 'prerouting': 'in', 'ingress': 'in'}.get(hook.group(1) if hook else '', 'both')
                result[start:index + 1] = [side] * (index + 1 - start)
                start = None
        return result

    def firewall_policy(self, kind, active, rules):
        words = {'ACCEPT': 'allow', 'DROP': 'deny', 'REJECT': 'reject', 'accept': 'allow', 'drop': 'deny'}
        policy = {'in': 'unknown', 'out': 'unknown'}
        if kind == 'ufw':
            try:
                with open(self.path('etc/default/ufw'), encoding='utf-8', errors='replace') as handle:
                    for line in handle.read(65536).splitlines():
                        found = re.fullmatch(r'\s*DEFAULT_(INPUT|OUTPUT)_POLICY="?(\w+)"?\s*', line)
                        if found:
                            policy['in' if found.group(1) == 'INPUT' else 'out'] = words.get(found.group(2), 'unknown')
            except OSError:
                pass
        elif kind == 'firewalld':
            code, output, error = self.text(self.firewalld_tool(active) + ['--get-target'])
            target = output.strip().strip('%')
            policy = {'in': {'default': 'reject', 'REJECT': 'reject', 'DROP': 'deny', 'ACCEPT': 'allow'}.get(target, 'unknown') if code == 0 else 'unknown', 'out': 'allow'}
            if self.firewalld_policy(active)[1]:
                code, output, error = self.text(self.firewalld_tool(active) + ['--policy=' + OUT_POLICY, '--get-target'])
                policy['out'] = {'CONTINUE': 'allow', 'ACCEPT': 'allow', 'REJECT': 'reject', 'DROP': 'deny'}.get(output.strip().strip('%'), 'unknown') if code == 0 else 'unknown'
        elif kind == 'iptables':
            for rule in rules:
                found = re.fullmatch(r'iptables -P (INPUT|OUTPUT) (\S+)', rule)
                if found:
                    policy['in' if found.group(1) == 'INPUT' else 'out'] = words.get(found.group(2), 'unknown')
        elif kind == 'nftables':
            policy = {'in': 'allow', 'out': 'allow'}
            for rule in rules:
                found = re.search(r'hook (input|output)\b(?:.*?policy (\w+))?', rule)
                if found:
                    verdict = words.get(found.group(2) or 'accept', 'unknown')
                    side = 'in' if found.group(1) == 'input' else 'out'
                    policy[side] = verdict if policy[side] == 'allow' else policy[side]
        return policy

    def firewalld_tool(self, active):
        if active:
            return [self.need('firewall-cmd'), '--permanent']
        return [self.need('firewall-offline-cmd')]

    def firewalld_policy(self, active):
        code, output, error = self.text(self.firewalld_tool(active) + ['--get-policies'])
        return code == 0, code == 0 and OUT_POLICY in output.split()

    def firewalld_outgoing(self, active, covered):
        supported, exists = self.firewalld_policy(active)
        if not supported:
            fail('The server management request is invalid.')
        if exists:
            return
        if active and not covered:
            fail('The server operation could not be completed safely.', 'uncertain')
        base = self.firewalld_tool(active)
        self.changed(base + ['--new-policy=' + OUT_POLICY])
        self.changed(base + ['--policy=' + OUT_POLICY, '--add-ingress-zone=HOST'])
        self.changed(base + ['--policy=' + OUT_POLICY, '--add-egress-zone=ANY'])
        if active:
            self.changed([self.need('firewall-cmd'), '--reload'])

    def firewalld_zones(self, active):
        base = self.firewalld_tool(active)
        code, output, error = self.text(base + ['--get-zones'])
        if code:
            return None
        zones = []
        for name in [name for name in output.split() if ZONE_NAME.fullmatch(name)][:64]:
            code, listed, error = self.text(base + ['--zone=' + name, '--list-interfaces'])
            zones.append({'name': name, 'interfaces': [] if code else [printable(item, 64) for item in listed.split()[:32]]})
        return zones

    def firewalld_zone_view(self, active, name, zones):
        status, rules = 'unreadable' if zones is None else '' if name in [zone['name'] for zone in zones] else 'missing', []
        for option, prefix in (('--list-services', 'service '), ('--list-ports', 'port '), ('--list-rich-rules', 'rich ')):
            if not status:
                code, output, error = self.text(self.firewalld_tool(active) + ['--zone=' + name, option])
                status = 'unreadable' if code else ''
                rules += [prefix + item.strip() for item in (output.splitlines() if 'rich' in option else output.split()) if item.strip()]
        return {'zone': name, 'status': status or ('ok' if rules else 'empty'), 'rules': [] if status else [printable(rule, 300) for rule in rules][:MAX_ROWS]}

    def firewall_rules(self, kind, active):
        rules = []
        if kind == 'ufw':
            code, output = self.working([self.tool('ufw'), 'show', 'added'])
            rules = [line[4:].strip() for line in output.splitlines() if line.startswith('ufw ')]
        elif kind == 'firewalld':
            base = self.firewalld_tool(active)
            for option, prefix, split in (('--list-services', 'service ', True), ('--list-ports', 'port ', True), ('--list-rich-rules', 'rich ', False)):
                code, output = self.working(base + [option])
                rules += [prefix + item for item in (output.split() if split else [line.strip() for line in output.splitlines()]) if item]
            if self.firewalld_policy(active)[1]:
                for option, prefix, split in (('--list-ports', 'out port ', True), ('--list-source-ports', 'out source-port ', True),
                                              ('--list-rich-rules', 'out rich ', False)):
                    code, output = self.working(base + ['--policy=' + OUT_POLICY, option])
                    rules += [prefix + item for item in (output.split() if split else [line.strip() for line in output.splitlines()]) if item]
        else:
            rules = self.raw_rules(kind)[0]
        return [printable(rule, 300) for rule in rules][:MAX_ROWS]

    def firewall_state(self, request=None):
        job = self.job()
        job = job if job and job['kind'] == 'package' else None
        state = {'ok': True, 'topic': 'firewall', 'kind': 'none', 'zone': '', 'active': False, 'editable': False, 'outgoing': False, 'port': self.port,
                 'rules': [], 'policy': {'in': 'unknown', 'out': 'unknown'}, 'installable': '', 'job': job}
        state.update(self.guard_state(isinstance(request, dict) and request.get('op') == 'inspect' and not request.get('background')))
        if job and job['running']:
            package = self.firewall_package()
            state['installable'] = package[1] if package else ''
            return self.sealed(state, 'installing')
        kind, active = self.firewall_kind()
        if kind == 'none':
            package = self.firewall_package()
            state['installable'] = package[1] if package else ''
            return self.sealed(state, 'none', state['installable'])
        marker = os.path.join(self.path(JOB_DIRECTORY), 'firewalld-new')
        if kind == 'firewalld' and os.path.exists(marker):
            if self.port and self.tool('firewall-offline-cmd'):
                self.text([self.tool('firewall-offline-cmd'), '--add-port=%d/tcp' % self.port])
            os.unlink(marker)
        editable = kind in ('ufw', 'firewalld')
        rules = self.firewall_rules(kind, active)
        covering = [rule for rule in rules if editable and self.covers(kind, rule)]
        zone = ''
        if kind == 'firewalld':
            zone = printable(self.text(self.firewalld_tool(active)[:1] + ['--get-default-zone'])[1], 60)
            wanted = request.get('zone') if isinstance(request, dict) and request.get('op') == 'inspect' else None
            if wanted is not None and (not isinstance(wanted, str) or not ZONE_NAME.fullmatch(wanted)):
                fail('The server management request is invalid.')
            zones = self.firewalld_zones(active)
            state['zones'] = zones or []
            if wanted and wanted != zone.strip():
                state['view'] = self.firewalld_zone_view(active, wanted, zones)
        sides, policy = self.directions(kind, rules), self.firewall_policy(kind, active, rules)
        outgoing = kind == 'ufw' or (kind == 'firewalld' and self.firewalld_policy(active)[0])
        answering = [rule for rule in rules if editable and policy['out'] in ('deny', 'reject') and self.replies(kind, rule)]
        kept = (covering if len(covering) == 1 else []) + (answering if len(answering) == 1 else [])
        if isinstance(request, dict) and request.get('op') == 'inspect' and request.get('logs') is True:
            state['log'], state['logging'] = self.firewall_log(kind, active)
        state['can_ports'] = bool(self.tool('ss'))
        if isinstance(request, dict) and request.get('op') == 'inspect' and request.get('ports') is True and state['can_ports']:
            rows = []
            for line in self.text([self.tool('ss'), '-l', '-n', '-t', '-u', '-p'])[1].splitlines():
                cells = line.split()
                if len(cells) >= 5 and cells[0] in ('tcp', 'udp') and ':' in cells[4]:
                    address, port = cells[4].rsplit(':', 1)
                    owner = re.search(r'users:\(\("([^"]{1,64})"', line)
                    rows.append((cells[0], int(port) if port.isdigit() else 0, printable(address, 64), printable(owner.group(1), 64) if owner else ''))
            state['log'] = '\n'.join('%-5s%-7s%-42s%s' % (row[0], row[1], row[2], row[3]) for row in sorted(set(rows))[:MAX_ROWS])
            state['logging'] = ''
        state.update({'kind': kind, 'zone': zone, 'active': active, 'editable': editable, 'outgoing': outgoing, 'policy': policy,
                      'defaults': {'in': editable and kind == 'ufw', 'out': editable and outgoing},
                      'rules': [{'text': rule, 'direction': side, 'removable': editable and rule not in kept} for rule, side in zip(rules, sides)]})
        return self.sealed(state, kind, active, rules, policy['in'], policy['out'])

    def firewall_apply(self, action, before):
        kind, active, operation = before['kind'], before['active'], action['kind']
        if operation == 'install':
            package = self.firewall_package()
            if kind != 'none' or not package or package[1] != before['installable']:
                fail('The server management request is invalid.')
            running = self.job()
            if running and running['running']:
                fail('An update is already running on this server.', 'refused')
            holder, busy = self.holder(package[0]), self.manager_busy(package[0])
            if busy and not holder and not self.waits(package[0], package[2][0]):
                fail('The package manager is busy on this server. Try again later.', 'refused', busy)
            self.package_job(package[0], 'package', package[2], holder)
            if package[1] == 'firewalld':
                with open(os.path.join(self.path(JOB_DIRECTORY), 'firewalld-new'), 'w', encoding='ascii') as handle:
                    handle.write('1\n')
            return
        if not before['editable'] or operation not in ('add', 'delete', 'enable', 'disable', 'policy'):
            fail('The server management request is invalid.')
        rules = [item['text'] for item in before['rules']]
        covered = any(self.covers(kind, rule) for rule in rules)
        ufw = self.tool('ufw')
        if operation == 'add':
            outgoing, verdict = action.get('direction', 'in') == 'out', action.get('verdict', 'allow')
            whole = action.get('port', '') == ''
            span, protocol, source = port_range(action.get('port')), action.get('protocol'), action.get('to' if outgoing else 'from', '')
            if ((not span and not whole) or (whole and not source) or (not whole and protocol not in ('tcp', 'udp')) or not isinstance(source, str)
                    or verdict not in ('allow', 'deny') or action.get('direction', 'in') not in ('in', 'out') or (outgoing and not before.get('outgoing'))):
                fail('The server management request is invalid.')
            if source:
                try:
                    network = ipaddress.ip_network(source, strict=False)
                except ValueError:
                    fail('The server management request is invalid.')
                source = str(network.network_address) if network.num_addresses == 1 else str(network)
            mine = not source or self.client is None or self.reaches(source)
            if verdict == 'deny' and not outgoing and (whole or protocol == 'tcp'):
                if not self.port:
                    fail('The server operation could not be completed safely.', 'uncertain')
                if (whole or span[0] <= self.port <= span[1]) and mine:
                    fail('This rule would block the SSH port of this connection.', 'blocked')
            if verdict == 'deny' and outgoing and (whole or protocol == 'tcp') and source and mine:
                fail('This rule would block the SSH port of this connection.', 'blocked')
            if whole and kind == 'ufw':
                self.changed([ufw, verdict, 'out', 'to', source] if outgoing else [ufw, verdict, 'from', source])
            elif whole:
                if outgoing:
                    self.firewalld_outgoing(active, covered)
                self.firewalld_change(active, '--add-rich-rule=rule family="%s" %s address="%s" %s' % (
                    'ipv6' if ':' in source else 'ipv4', 'destination' if outgoing else 'source', source, 'accept' if verdict == 'allow' else 'reject'), outgoing)
                return
            elif kind == 'ufw':
                port = str(span[0]) if span[0] == span[1] else '%d:%d' % span
                if outgoing:
                    self.changed([ufw, verdict, 'out', 'to', source, 'port', port, 'proto', protocol] if source else [ufw, verdict, 'out', port + '/' + protocol])
                else:
                    self.changed([ufw, verdict, 'from', source, 'to', 'any', 'port', port, 'proto', protocol] if source else [ufw, verdict, port + '/' + protocol])
            else:
                port = str(span[0]) if span[0] == span[1] else '%d-%d' % span
                family = 'ipv6' if source and ':' in source else 'ipv4'
                if outgoing:
                    self.firewalld_outgoing(active, covered)
                if source:
                    option = '--add-rich-rule=rule family="%s" %s address="%s" port port="%s" protocol="%s" %s' % (
                        family, 'destination' if outgoing else 'source', source, port, protocol, 'accept' if verdict == 'allow' else 'reject')
                elif verdict == 'allow':
                    option = '--add-port=' + port + '/' + protocol
                else:
                    option = '--add-rich-rule=rule port port="%s" protocol="%s" reject' % (port, protocol)
                self.firewalld_change(active, option, outgoing)
        elif operation == 'delete':
            rule = action.get('rule')
            if rule not in rules:
                fail('The server management request is invalid.')
            if self.covers(kind, rule) and sum(1 for item in rules if self.covers(kind, item)) == 1:
                fail('This rule keeps the SSH port of this connection open and cannot be removed.', 'blocked')
            if (before['policy']['out'] in ('deny', 'reject') and self.replies(kind, rule)
                    and sum(1 for item in rules if self.replies(kind, item)) == 1):
                fail('This rule keeps the SSH port of this connection open and cannot be removed.', 'blocked')
            if kind == 'ufw':
                try:
                    words = shlex.split(rule)
                except ValueError:
                    fail('The server management request is invalid.')
                self.changed([ufw, '--force', 'delete'] + words)
            else:
                outgoing = rule.startswith('out ')
                name, mark, value = (rule[4:] if outgoing else rule).partition(' ')
                self.firewalld_change(active, {'service': '--remove-service=', 'port': '--remove-port=', 'source-port': '--remove-source-port=',
                                              'rich': '--remove-rich-rule='}[name] + value, outgoing)
        elif operation == 'policy':
            side, verdict = action.get('direction'), action.get('verdict')
            if side not in ('in', 'out') or verdict not in ('allow', 'deny') or not before.get('defaults', {}).get(side):
                fail('The server management request is invalid.')
            if not self.port or (kind == 'firewalld' and active and not covered):
                fail('The server operation could not be completed safely.', 'uncertain')
            answered = any(self.replies(kind, rule) for rule in rules)
            previous = before['policy'][side] if before['policy'][side] in ('allow', 'reject', 'deny') else 'allow'
            if verdict == 'deny' and kind == 'ufw':
                self.guard([[ufw, 'default', previous, 'incoming' if side == 'in' else 'outgoing']])
            elif verdict == 'deny':
                self.guard([self.firewalld_tool(active) + ['--policy=' + OUT_POLICY, '--set-target=CONTINUE']]
                           + ([[self.need('firewall-cmd'), '--reload']] if active else []))
            self.policy_change(kind, active, side, verdict, covered, answered)
        elif operation == 'enable':
            if not self.port:
                fail('The server operation could not be completed safely.', 'uncertain')
            if kind == 'ufw':
                if not covered:
                    self.changed([ufw, 'allow', '%d/tcp' % self.port])
                if before['policy']['out'] in ('deny', 'reject') and not any(self.replies(kind, rule) for rule in rules):
                    self.changed([ufw, 'allow', 'out', 'proto', 'tcp', 'from', 'any', 'port', str(self.port)])
                self.changed([ufw, '--force', 'enable'])
                self.ufw_at_boot()
            else:
                if not covered:
                    self.changed(self.firewalld_tool(active) + ['--add-port=%d/tcp' % self.port])
                for zone in self.connection_zones(active):
                    if self.text(self.firewalld_tool(active) + ['--zone=' + zone, '--query-port=%d/tcp' % self.port])[0] != 0:
                        self.changed(self.firewalld_tool(active) + ['--zone=' + zone, '--add-port=%d/tcp' % self.port])
                systemctl = self.need('systemctl')
                enabled = self.text([systemctl, 'is-enabled', 'firewalld.service'])[1].strip() == 'enabled'
                self.guard([[systemctl, 'stop', 'firewalld.service']] + ([] if enabled else [[systemctl, 'disable', 'firewalld.service']]))
                self.changed([systemctl, 'enable', '--now', 'firewalld.service'])
        else:
            if kind == 'ufw':
                self.changed([ufw, 'disable'])
            else:
                self.changed([self.need('systemctl'), 'disable', '--now', 'firewalld.service'])

    def ufw_at_boot(self):
        init = self.init_system()
        if init == 'systemd':
            systemctl = self.tool('systemctl')
            if self.text([systemctl, 'is-enabled', 'ufw.service'])[1].strip() == 'disabled':
                self.changed([systemctl, 'enable', 'ufw.service'])
        elif init == 'openrc':
            if os.path.isfile(self.path('etc/init.d/ufw')) and not glob.glob(self.path('etc/runlevels/*/ufw')):
                self.changed([self.tool('rc-update'), 'add', 'ufw', 'default'])
        elif init == 'runit':
            if os.path.isfile(self.path('etc/sv/ufw/run')) and not os.path.lexists(self.path('var/service/ufw')):
                self.runit_link('ufw')

    def connection_zones(self, active):
        ip = self.tool('ip')
        if not ip or self.client is None:
            return []
        code, output, error = self.text([ip, '-o', 'route', 'get', str(self.client)])
        device = re.search(r'\bdev\s+([A-Za-z0-9_.:@-]{1,32})', output) if code == 0 else None
        if not device:
            return []
        default = self.text(self.firewalld_tool(active) + ['--get-default-zone'])[1].strip()
        code, zone, error = self.text(self.firewalld_tool(active) + ['--get-zone-of-interface=' + device.group(1).split('@')[0]])
        zone = zone.strip()
        return [zone] if code == 0 and re.fullmatch(r'[A-Za-z0-9_-]{1,32}', zone) and zone != default else []

    def policy_change(self, kind, active, side, verdict, covered, answered):
        ufw = self.tool('ufw')
        if kind == 'ufw':
            if verdict == 'deny' and side == 'in' and not covered:
                self.changed([ufw, 'allow', '%d/tcp' % self.port])
            if verdict == 'deny' and side == 'out' and not answered:
                self.changed([ufw, 'allow', 'out', 'proto', 'tcp', 'from', 'any', 'port', str(self.port)])
            self.changed([ufw, 'default', verdict, 'incoming' if side == 'in' else 'outgoing'])
        else:
            self.firewalld_outgoing(active, covered)
            if verdict == 'deny' and not answered:
                self.firewalld_change(active, '--add-source-port=%d/tcp' % self.port, True)
            self.changed(self.firewalld_tool(active) + ['--policy=' + OUT_POLICY, '--set-target=' + ('REJECT' if verdict == 'deny' else 'CONTINUE')])
            if active:
                self.changed([self.need('firewall-cmd'), '--reload'])

    def firewalld_change(self, active, option, outgoing=False):
        target = ['--policy=' + OUT_POLICY] if outgoing else []
        if active:
            self.changed([self.need('firewall-cmd')] + target + [option])
        self.changed(self.firewalld_tool(active) + target + [option])

    def init_system(self):
        if self.tool('systemctl') and os.path.isdir(self.path('run/systemd/system')):
            return 'systemd'
        if self.tool('rc-service') and self.tool('rc-update') and os.path.isdir(self.path('etc/init.d')) and os.path.isdir(self.path('run/openrc')):
            return 'openrc'
        if self.tool('sv') and os.path.isdir(self.path('etc/sv')) and os.path.isdir(self.path('var/service')):
            return 'runit'
        return ''

    def runit_link(self, name):
        link = self.path('var/service/' + name)
        if not os.path.lexists(link):
            os.symlink(self.path('etc/sv/' + name), link)
        self.runit_wait(link)

    @staticmethod
    def runit_wait(link):
        for wait in range(120):
            try:
                fd = os.open(os.path.join(link, 'supervise', 'ok'), os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                try:
                    if stat.S_ISFIFO(os.fstat(fd).st_mode):
                        return
                finally:
                    os.close(fd)
            except OSError:
                pass
            time.sleep(0.1)
        fail('A server command timed out.', 'timeout', os.path.basename(link))

    def log_tail(self, name):
        base = os.path.realpath(self.path('var/log'))
        path = os.path.realpath(os.path.join(base, name))
        try:
            info = os.stat(path)
            if not path.startswith(base + os.sep) or not stat.S_ISREG(info.st_mode):
                return []
            with open(path, 'rb') as handle:
                handle.seek(max(0, info.st_size - MAX_LOG_BYTES))
                raw = handle.read(MAX_LOG_BYTES)
        except OSError:
            return []
        return [] if b'\x00' in raw[:4096] else printable(raw, MAX_LOG_BYTES).splitlines()

    def firewall_log(self, kind, active):
        parts, journal, read = [], self.tool('journalctl'), False
        if journal:
            query = [journal, '--no-pager', '-q', '-o', 'short-iso', '-n', '4000', '_TRANSPORT=kernel']
            for unit in FIREWALL_UNITS:
                query += ['+', '_SYSTEMD_UNIT=%s.service' % unit]
            code, output, error = self.text(query, 40)
            if code == 0 and output.strip():
                read = True
                parts.append(('journal', [line for line in printable(output, 4 * MAX_LOG_BYTES).splitlines()
                                          if ' kernel: ' not in line[:160] or FIREWALL_PACKET.search(line)]))
        if not read and self.tool('dmesg'):
            code, output, error = self.text([self.tool('dmesg')])
            parts.append(('dmesg', [line for line in printable(output, 4 * MAX_LOG_BYTES).splitlines() if FIREWALL_PACKET.search(line)] if code == 0 else []))
        for name in FIREWALL_FILES[2 if read else 0:]:
            parts.append(('/var/log/' + name, self.log_tail(name)))
        for name in () if read else KERNEL_FILES:
            parts.append(('/var/log/' + name, [line for line in self.log_tail(name) if FIREWALL_PACKET.search(line)]))
        parts = [(name, lines[-1000:]) for name, lines in parts if lines]
        text = '\n'.join(line for name, lines in parts for line in (['# ' + name] if len(parts) > 1 else []) + lines)
        setting = ''
        if kind == 'ufw':
            setting = next((line.strip() for line in self.text([self.tool('ufw'), 'status', 'verbose'])[1].splitlines() if line.startswith('Logging:')), '')
        elif kind == 'firewalld' and active:
            code, output, error = self.text([self.tool('firewall-cmd'), '--get-log-denied'])
            setting = 'LogDenied: ' + output.strip() if code == 0 and output.strip() else ''
        return text[-MAX_LOG_BYTES:], printable(setting, 80)

    def log_sources(self):
        sources = []
        journal = self.tool('journalctl')
        probe = self.text([journal, '-n', '1', '--no-pager', '-q']) if journal else (1, '', '')
        if probe[0] == 0:
            sources += [{'id': name, 'size': -1, 'empty': not probe[1].strip()} for name, options in JOURNALS]
        kernel = self.text([self.tool('dmesg')]) if not (probe[0] == 0 and probe[1].strip()) and self.tool('dmesg') else (1, '', '')
        if kernel[0] == 0:
            sources.append({'id': 'dmesg', 'size': -1, 'empty': not kernel[1].strip()})
        base = os.path.realpath(self.path('var/log'))
        names = list(LOG_FILES)
        for pattern in LOG_PATTERNS:
            names += sorted(os.path.relpath(found, base) for found in glob.glob(os.path.join(base, pattern)))[-4:]
        for name in names:
            path = os.path.realpath(os.path.join(base, name))
            try:
                info = os.stat(path)
            except OSError:
                continue
            if path.startswith(base + os.sep) and stat.S_ISREG(info.st_mode):
                sources.append({'id': 'file:/var/log/' + name, 'size': info.st_size, 'path': path, 'identity': (info.st_dev, info.st_ino)})
        if not sources:
            fail('No system logs were found on this server.')
        return sources

    def log_open(self, chosen, flags):
        try:
            fd = os.open(chosen['path'], flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except OSError:
            fail('The server did not accept the change.', 'refused', 'log')
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != chosen['identity']:
            os.close(fd)
            fail('The server did not accept the change.', 'refused', 'log')
        return fd

    def logs_state(self, request=None):
        request = request or {}
        wanted, lines = request.get('source'), request.get('lines', 500)
        sources = self.log_sources()
        if not isinstance(lines, int) or isinstance(lines, bool) or not 10 <= lines <= 5000:
            fail('The server management request is invalid.')
        chosen = next((item for item in sources if item['id'] == wanted), None) if isinstance(wanted, str) else None
        if chosen is None:
            chosen = next((item for item in sources if item['size'] != 0 and not item.get('empty')), sources[0])
        if chosen['id'].startswith('file:'):
            with os.fdopen(self.log_open(chosen, os.O_RDONLY), 'rb') as handle:
                handle.seek(max(0, chosen['size'] - MAX_LOG_BYTES))
                raw = handle.read(MAX_LOG_BYTES)
            if b'\x00' in raw[:4096]:
                raw = b''
        elif chosen['id'] == 'dmesg':
            code, raw, error = self.run([self.tool('dmesg')], None, 20)
        else:
            options = list(dict(JOURNALS)[chosen['id']])
            unit, level, since = request.get('unit'), request.get('priority'), request.get('since')
            if (unit is not None and not (isinstance(unit, str) and UNIT.fullmatch(unit))) or since not in (None, 'hour', 'day', 'week', 'boot') or (
                    level is not None and (isinstance(level, bool) or level not in range(8))):
                fail('The server management request is invalid.')
            if chosen['id'] == 'journal':
                options += (['-u', unit] if unit else []) + (['-p', str(level)] if level is not None else [])
            options += (['-b', '-1'] if since == 'boot' else ['--since', {'hour': '-1h', 'day': '-1d', 'week': '-7d'}[since]]) if since else []
            code, raw, error = self.run([self.tool('journalctl'), '--no-pager', '-q', '-o', 'short-iso', '-n', str(lines)] + list(options), None, 40)
        text = '\n'.join(printable(raw[-MAX_LOG_BYTES:], MAX_LOG_BYTES).splitlines()[-lines:])
        state = {'ok': True, 'topic': 'logs', 'source': chosen['id'], 'text': text,
                 'sources': [{'id': item['id'], 'size': item['size']} for item in sources]}
        if not chosen['id'].startswith('file:') and code != 0:
            state['error'] = '\n'.join(printable(error.decode('utf-8', 'replace') or 'exit %d' % code, 2000).splitlines()[:3])[:300]
        self.shown_log = (chosen['id'], chosen.get('identity'))
        return self.sealed(state, 'logs', chosen['id'], list(chosen.get('identity', ())))

    def logs_apply(self, action, before):
        source = action.get('source')
        chosen = next((item for item in self.log_sources() if item['id'] == source), None)
        if action['kind'] != 'clear' or chosen is None or source != before['source']:
            fail('The server management request is invalid.')
        if source.startswith('file:'):
            shown = getattr(self, 'shown_log', None)
            if not shown or shown[0] != source or not shown[1]:
                fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
            with os.fdopen(self.log_open(dict(chosen, identity=shown[1]), os.O_RDWR), 'r+b') as handle:
                handle.truncate(0)
        elif source == 'dmesg':
            self.changed([self.need('dmesg'), '-C'])
        else:
            self.changed([self.need('journalctl'), '--rotate'])
            self.changed([self.need('journalctl'), '--vacuum-time=1s'])

    def swap_state(self, request=None):
        memory, active, table, system = 0, [], [], ''
        try:
            with open(self.path('proc/meminfo'), encoding='ascii', errors='replace') as handle:
                for line in handle:
                    if line.startswith('MemTotal:'):
                        memory = int(line.split()[1]) // 1024
            with open(self.path('proc/swaps'), encoding='utf-8', errors='replace') as handle:
                for line in handle.read().splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[2].isdigit() and parts[3].isdigit():
                        active.append((parts[0].replace('\\040', ' '), parts[1], (int(parts[2]) + 1023) // 1024, int(parts[3]) // 1024))
            with open(self.path('proc/mounts'), encoding='utf-8', errors='replace') as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == '/':
                        system = parts[2]
        except (OSError, ValueError):
            fail('A required server program does not work on this server.', 'unsupported', 'proc')
        try:
            with open(self.path('etc/fstab'), encoding='utf-8', errors='replace') as handle:
                table = [line.split()[0] for line in handle if len(line.split()) >= 3 and line.split()[2] == 'swap']
        except OSError:
            pass
        known = lambda name: name in table or any(item[0] == name for item in active)
        name = '/nito.swap' if known('/nito.swap') or (os.path.lexists(self.path('swapfile')) and not known('/swapfile')) else '/swapfile'
        if not known(name):
            found = [item[0] for item in active if item[1] == 'file' and self.swap_adoptable(item[0])]
            if len(found) == 1:
                name = found[0]
        size = next((item[2] for item in active if item[0] == name), 0)
        space = os.statvfs(self.path(''))
        try:
            held = os.lstat(self.path(name[1:])).st_blocks * 512 // 1048576
        except OSError:
            held = 0
        free = space.f_bavail * space.f_frsize // 1048576 + held
        other = [{'name': printable(item[0], 200), 'kind': printable(item[1], 20), 'size': item[2]} for item in active if item[0] != name]
        state = {'ok': True, 'topic': 'swap', 'path': name, 'size': size, 'other': other, 'memory': memory, 'free': free, 'max': free // 2,
                 'used': sum(item[3] for item in active), 'system': printable(system, 40),
                 'supported': system in SWAP_SYSTEMS and not space.f_flag & os.ST_RDONLY
                 and not (system == 'btrfs' and os.path.lexists(self.path('.snapshots')))}
        return self.sealed(state, 'swap', name, size, [(item['name'], item['size']) for item in other])

    def swap_signed(self, path):
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                return False
            with open(path, 'rb') as handle:
                for page in (4096, 8192, 16384, 65536):
                    handle.seek(page - 10)
                    if handle.read(10) in (b'SWAPSPACE2', b'SWAP-SPACE'):
                        return True
        except OSError:
            pass
        return False

    def swap_adoptable(self, name):
        if not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}', name) or '..' in name.split('/') or '//' in name or name.endswith('/'):
            return False
        try:
            item, root = os.lstat(self.path(name[1:])), os.lstat(self.path(''))
        except OSError:
            return False
        return stat.S_ISREG(item.st_mode) and item.st_nlink == 1 and item.st_dev == root.st_dev

    def swap_table(self, name, present, line=None):
        table = self.path('etc/fstab')
        try:
            lock = os.open(os.path.join(os.path.dirname(table), '.fstab.nito.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError:
            fail('The server did not accept the change.', 'refused', 'fstab')
        try:
            for attempt in range(50):
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                fail('The server did not accept the change.', 'refused', 'fstab')
            lines = self.swap_lines(table)
            ours = [entry for entry in lines if entry.split()[:1] == [name] and entry.split()[2:3] in ([], ['swap'])]
            kept = [entry for entry in lines if entry not in ours]
            kept += [line or name + ' none swap sw 0 0'] if present else []
            if kept != lines:
                try:
                    mode = stat.S_IMODE(os.stat(table).st_mode)
                except FileNotFoundError:
                    mode = 0o644
                temporary = table + '.nito-' + secrets.token_hex(8)
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                with os.fdopen(fd, 'w', encoding='utf-8', errors='surrogateescape') as handle:
                    handle.write('\n'.join(kept) + '\n')
                    handle.flush()
                    os.fchmod(fd, mode)
                    os.fsync(fd)
                if self.swap_lines(table) != lines:
                    os.unlink(temporary)
                    fail('The server did not accept the change.', 'refused', 'fstab')
                os.replace(temporary, table)
                directory = os.open(os.path.dirname(table), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            os.close(lock)
        return ours[0] if ours and len(ours[0].split()) >= 3 and ours[0].split()[2] == 'swap' else None

    def swap_lines(self, table):
        try:
            with open(table, encoding='utf-8', errors='surrogateescape') as handle:
                return handle.read().splitlines()
        except FileNotFoundError:
            return []
        except OSError:
            fail('The server did not accept the change.', 'refused', 'fstab')

    def swap_time(self, limit, reserve=SWAP_RESERVE):
        left = self.deadline - time.monotonic()
        if reserve is None:
            return min(limit, max(2, left))
        if left - reserve < 3:
            fail('A server command timed out.', 'timeout')
        return min(limit, left - reserve)

    def swap_create(self, path, size, system, zeros, reserve=SWAP_RESERVE):
        if os.path.lexists(path):
            os.unlink(path)
        btrfs = self.tool('btrfs') if system == 'btrfs' and not zeros else None
        if btrfs and self.text([btrfs, 'filesystem', 'mkswapfile', '--size', '%dm' % size, path], self.swap_time(60, reserve))[0] == 0:
            return
        if os.path.lexists(path):
            os.unlink(path)
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        if system == 'btrfs':
            self.changed([self.need('chattr'), '+C', path], self.swap_time(60, reserve))
        fallocate = None if zeros else self.tool('fallocate')
        if not fallocate or self.text([fallocate, '-l', '%dM' % size, path], self.swap_time(60, reserve))[0] != 0:
            if size > 4096:
                fail('The server did not accept the change.', 'refused', 'fallocate')
            self.changed([self.need('dd'), 'if=/dev/zero', 'of=' + path, 'bs=1M', 'count=%d' % size], self.swap_time(70, reserve))
        self.changed([self.need('mkswap'), path], self.swap_time(30, reserve))

    def swap_apply(self, action, before):
        size = action.get('size')
        if action['kind'] != 'set' or not isinstance(size, int) or isinstance(size, bool) or size < 0:
            fail('The server management request is invalid.')
        if not before['supported']:
            fail('Swap files are not supported on the file system of this server.', 'unsupported', before['system'])
        if 0 < size < 128:
            fail('The server management request is invalid.')
        if size > before['max']:
            fail('The swap size is larger than half of the free disk space.', 'refused')
        if size == before['size']:
            return
        path = self.path(before['path'][1:])
        if os.path.lexists(path) and not before['size'] and not self.swap_signed(path):
            fail('The server did not accept the change.', 'refused', before['path'])
        if not size:
            self.changed([self.need('swapoff'), path], self.swap_time(70, None))
            try:
                previous = self.swap_table(before['path'], False)
            except (Error, OSError):
                self.run([self.need('swapon'), path], None, self.swap_time(30, None))
                raise
            try:
                if os.path.lexists(path):
                    os.unlink(path)
            except OSError:
                options = previous.split()[3].split(',') if previous and len(previous.split()) > 3 else []
                priority = next((['-p', item[4:]] for item in options if re.fullmatch(r'pri=-?[0-9]{1,5}', item)), [])
                self.run([self.need('swapon')] + priority + [path], None, self.swap_time(30, None))
                try:
                    self.swap_table(before['path'], True, previous)
                except (Error, OSError):
                    pass
                raise
            return
        previous = self.swap_line(before['path'])
        options = previous.split()[3].split(',') if previous and len(previous.split()) > 3 else []
        priority = next((['-p', item[4:]] for item in options if re.fullmatch(r'pri=-?[0-9]{1,5}', item)), [])
        fresh, kept = path + '.nito-new', path + '.nito-old'
        for leftover in (fresh, kept):
            if os.path.lexists(leftover) and stat.S_ISREG(os.lstat(leftover).st_mode):
                os.unlink(leftover)
        space = os.statvfs(os.path.dirname(path))
        if size + 64 > space.f_bavail * space.f_frsize // 1048576:
            fail('The server did not accept the change.', 'refused', 'Not enough free space beside the current swap file')
        try:
            self.swap_create(fresh, size, before['system'], False)
            if before['size']:
                self.changed([self.need('swapoff'), path], self.swap_time(70))
        except (Error, OSError):
            if os.path.lexists(fresh):
                os.unlink(fresh)
            raise
        moved = placed = active = False
        try:
            if os.path.lexists(path):
                os.rename(path, kept)
                moved = True
            os.rename(fresh, path)
            placed = True
            if self.text([self.need('swapon')] + priority + [path], self.swap_time(30))[0] != 0:
                if size > 4096:
                    self.changed([self.need('swapon')] + priority + [path], self.swap_time(30))
                self.swap_create(path, size, before['system'], True)
                self.changed([self.need('swapon')] + priority + [path], self.swap_time(30))
            active = True
            self.swap_at_boot()
            if previous is None:
                self.swap_table(before['path'], True)
        except (Error, OSError):
            if active:
                self.run([self.need('swapoff'), path], None, self.swap_time(70, None))
            if placed and os.path.lexists(path):
                os.unlink(path)
            if moved:
                os.rename(kept, path)
            if os.path.lexists(fresh):
                os.unlink(fresh)
            if before['size'] and (moved or not placed):
                self.run([self.need('swapon')] + priority + [path], None, self.swap_time(30, None))
            raise
        try:
            if os.path.lexists(kept):
                os.unlink(kept)
        except OSError:
            pass

    def swap_at_boot(self):
        if (self.init_system() == 'openrc' and os.path.isfile(self.path('etc/init.d/swap'))
                and not glob.glob(self.path('etc/runlevels/*/swap'))):
            self.changed([self.tool('rc-update'), 'add', 'swap', 'boot'], 30)

    def swap_line(self, name):
        ours = [entry for entry in self.swap_lines(self.path('etc/fstab')) if entry.split()[:1] == [name] and entry.split()[2:3] in ([], ['swap'])]
        return ours[0] if ours and len(ours[0].split()) >= 3 and ours[0].split()[2] == 'swap' else None

    def reboot_commands(self):
        commands = []
        if self.tool('systemctl') and os.path.isdir(self.path('run/systemd/system')):
            commands.append([self.tool('systemctl'), 'reboot'])
        if self.tool('shutdown'):
            commands.append([self.tool('shutdown'), '-r', 'now'])
        if self.tool('reboot'):
            commands.append([self.tool('reboot')])
        if not commands:
            fail('A required server program is unavailable.', 'unsupported', 'reboot')
        return commands

    def reboot_state(self, request=None):
        command = self.reboot_commands()[0]
        try:
            with open(self.path('proc/sys/kernel/hostname'), encoding='utf-8', errors='replace') as handle:
                host = printable(handle.read(), 120)
        except OSError:
            host = ''
        state = {'ok': True, 'topic': 'reboot', 'system': printable(self.release().get('PRETTY_NAME', ''), 120), 'host': host,
                 'requested': bool(getattr(self, 'rebooting', False)), 'off': getattr(self, 'rebooting', '') == 'off',
                 'delay': bool(self.tool('shutdown')), 'scheduled': os.path.exists(self.path('run/systemd/shutdown/scheduled')),
                 'planned': getattr(self, 'planned', None)}
        return self.sealed(state, 'reboot', os.path.basename(command[0]))

    def reboot_apply(self, action, before):
        kind, minutes = action['kind'], action.get('minutes', 0)
        if kind not in ('reboot', 'poweroff', 'cancel') or minutes not in (0, 5, 15, 60) or isinstance(minutes, bool) or (minutes and kind != 'reboot'):
            fail('The server management request is invalid.')
        environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'}
        if kind == 'cancel':
            if not before['scheduled'] or not before['delay']:
                fail('The server management request is invalid.')
            self.changed([self.need('shutdown'), '-c'])
            self.planned = -1
            return None
        if minutes:
            if not before['delay']:
                fail('The server management request is invalid.')
            self.spawn([self.need('shutdown'), '-r', '+%d' % minutes], environment)
            self.planned = minutes
            return None
        if kind == 'poweroff':
            ways = [[self.tool(name)] + words for name, words in (('systemctl', ['poweroff']), ('shutdown', ['-h', 'now']), ('poweroff', [])) if self.tool(name)
                    and (name != 'systemctl' or os.path.isdir(self.path('run/systemd/system')))]
            if not ways:
                fail('A required server program is unavailable.', 'unsupported', 'poweroff')
            self.spawn([self.need('sh'), '-c', 'sleep 2; ' + ' || '.join(' '.join(shlex.quote(word) for word in way) for way in ways)], environment)
            self.rebooting = 'off'
            return None
        script = 'sleep 2; ' + ' || '.join(' '.join(shlex.quote(word) for word in command) for command in self.reboot_commands())
        self.spawn([self.need('sh'), '-c', script], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'})
        self.rebooting = True

def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    login = None
    try:
        login = context()
    except (OSError, KeyError, ValueError):
        pass
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ['LC_ALL'] = 'C'
    os.environ['LANG'] = 'C'
    system = None
    request = {}
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            fail('The server management request is too large.')
        request = json.loads(raw)
        if not isinstance(request, dict) or request.get('op') not in ('inspect', 'apply') or request.get('topic') not in TOPICS or not isinstance(login, dict):
            fail('The server management request is invalid.')
        if os.geteuid() != 0:
            response = elevate(request, login)
        else:
            request.pop('sudoPassword', None)
            system = System(login)
            response = system.handle(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code, 'detail': error.detail}
        if system is not None and error.code in ('refused', 'changed', 'blocked'):
            try:
                response['state'] = getattr(system, request['topic'] + '_state')(request)
            except (Error, OSError, ValueError):
                pass
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        response = {'ok': False, 'error': 'The server operation could not be completed safely.', 'code': 'denied'}
    output = encoded(response)
    if len(output) > MAX_REQUEST:
        output = encoded({'ok': False, 'error': 'The server response is too large.', 'code': 'unsupported'})
    sys.stdout.buffer.write(output + b'\n')
    sys.stdout.buffer.flush()

if __name__ == '__main__':
    main()
