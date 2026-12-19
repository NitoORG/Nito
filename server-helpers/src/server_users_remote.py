import base64
import fnmatch
import glob
import hashlib
import ipaddress
import json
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

MAX_REQUEST = 2 * 1024 * 1024
MAX_ACCOUNTS = 8192
MAX_KEY = 16 * 1024
NO_SSH_GROUP = 'nito-nossh'
ADMIN_GROUPS = ('sudo', 'wheel', 'admin')
PROGRAM_DIRECTORIES = ('/usr/sbin', '/sbin', '/usr/bin', '/bin')
REQUIRED_PROGRAMS = ('useradd', 'usermod', 'userdel', 'groupadd', 'groupdel', 'chpasswd', 'passwd')
NAME = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
KEY = re.compile(r'(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|'
                 r'sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/]{16,}={0,2})(?: ([^\x00-\x1f\x7f]{0,255}))?')
BLOCK = '# Added by Nito Users: members of this group cannot log in over SSH.\nDenyGroups ' + NO_SSH_GROUP + '\n'

class Error(Exception):
    def __init__(self, message, code='unsupported', detail=''):
        super().__init__(message)
        self.code = code
        self.detail = detail

def fail(message, code='unsupported', detail=''):
    raise Error(message, code, detail)

def encoded(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()

def trusted_program(path):
    if not isinstance(path, str) or not path.startswith('/'):
        fail('A required server program is unavailable.')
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
    return path

def command(arguments, data=None, timeout=12):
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

def printable(data):
    value = data.decode('utf-8', 'replace') if isinstance(data, bytes) else str(data)
    return ''.join(ch if ch == '\n' or (ch.isprintable() and ch != '�') else ' ' for ch in value).strip()[-600:]

def source_code():
    source = globals().get('__nito_source__')
    if not isinstance(source, str):
        with open(__file__, encoding='utf-8') as handle:
            source = handle.read()
    if len(source.encode('utf-8')) > 81920:
        fail('The remote management helper is too large.')
    return source

def context():
    supplied = globals().get('__nito_context__')
    if supplied is not None:
        return supplied
    account = pwd.getpwuid(os.getuid())
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*\$?', account.pw_name):
        fail('This server account name cannot be managed safely.')
    fields = os.environ.get('SSH_CONNECTION', '').split()
    known = len(fields) == 4
    return {'uid': account.pw_uid, 'user': account.pw_name, 'client': fields[0] if known else '',
            'server': fields[2] if known else '', 'port': fields[3] if known else ''}

def elevate(request, login):
    sudo = next((trusted_program(path) for path in ('/usr/bin/sudo', '/bin/sudo', '/usr/local/bin/sudo') if os.path.exists(path)), None)
    doas = None if sudo else next((trusted_program(path) for path in ('/usr/bin/doas', '/bin/doas', '/usr/local/bin/doas') if os.path.exists(path)), None)
    if not sudo and not doas:
        fail('Nito Users needs root: connect as root or with an account that may use sudo or doas.', 'no_sudo')
    python = trusted_program(sys.executable)
    password = request.pop('sudoPassword', None)
    if password is not None and (not isinstance(password, str) or len(password) > 1024 or any(ch in password for ch in '\r\n\x00')):
        fail('The sudo password is invalid.', 'denied')
    marker = ('NITO-ROOT-' + secrets.token_hex(16) + '\n').encode()
    wrapper = ('import os,sys;os.geteuid()==0 or sys.exit(127);sys.stdout.buffer.write(' + repr(marker)
               + ');sys.stdout.buffer.flush();__nito_source__=' + repr(source_code()) + ';__nito_context__='
               + repr(login) + ';exec(compile(__nito_source__,"<nito-server-users>","exec"))')
    if len(wrapper.encode('utf-8')) > 122880:
        fail('The privileged helper argument is too large.')
    payload = encoded(request)

    def invoke(arguments, data):
        try:
            code, output, error = command(arguments, data, 65)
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
        fail('Nito Users needs root: connect as root or with an account that may use sudo or doas.', 'no_sudo')
    if password is None:
        fail('Administrator authentication is required before changes can be made.', 'needs_sudo')
    response, error = invoke([sudo, '-S', '-k', '-p', '', '--', python, '-I', '-c', wrapper],
                             password.encode('utf-8') + b'\n' + payload)
    password = None
    if response is not None:
        return response
    if any(words in error for words in (b'is not in the sudoers file', b'is not allowed to run sudo', b'may not run sudo')):
        fail('Nito Users needs root: connect as root or with an account that may use sudo or doas.', 'no_sudo')
    fail('Administrator authentication or permission was denied.', 'denied')

def serving_daemon(proc='/proc'):
    pid, found = os.getpid(), None
    for unused in range(64):
        try:
            with open('%s/%d/stat' % (proc, pid), encoding='utf-8', errors='replace') as handle:
                parent = int(handle.read(4096).rsplit(')', 1)[1].split()[1])
            program = os.path.basename(os.readlink('%s/%d/exe' % (proc, pid))).split(' ')[0]
            with open('%s/%d/cmdline' % (proc, pid), 'rb') as handle:
                raw = handle.read(65536)
        except (OSError, ValueError, IndexError):
            break
        if program in ('sshd', 'sshd-session', 'sshd-auth'):
            found = (pid, raw)
        if parent <= 1:
            break
        pid = parent
    if not found:
        return None
    return {'pid': found[0], 'config': daemon_config(found[1])}

def daemon_config(raw):
    values = [value.decode('utf-8', 'replace') for value in raw.split(b'\0') if value]
    if len(values) == 1 and values[0].startswith('sshd: '):
        if ' [listener]' not in values[0]:
            return None
        try:
            values = shlex.split(values[0][6:].split(' [listener]', 1)[0])
        except ValueError:
            return None
    if not values or os.path.basename(values[0]) != 'sshd':
        return None
    config, index = '/etc/ssh/sshd_config', 1
    while index < len(values):
        value = values[index]
        index += 1
        if value[:2] in ('-f', '-o', '-p', '-h', '-c', '-g', '-u', '-E', '-C'):
            argument = value[2:]
            if not argument:
                if index == len(values):
                    return None
                argument = values[index]
                index += 1
            if value[:2] == '-f':
                config = argument
        elif not value.startswith('-') or 'f' in value:
            return None
    return config

class Users:
    def __init__(self, login, root='/', programs=PROGRAM_DIRECTORIES, run=command, trusted=trusted_program,
                 daemons=('/usr/sbin', '/sbin', '/usr/local/sbin'), owner=0, daemon=serving_daemon):
        self.login, self.root, self.programs, self.run, self.trusted = login, root, programs, run, trusted
        self.daemons, self.owner, self.daemon = daemons, owner, daemon() if callable(daemon) else daemon

    def path(self, value):
        return os.path.join(self.root, value.lstrip('/'))

    def online(self):
        for name, arguments in (('who', []), ('loginctl', ['list-users', '--no-legend'])):
            tool = self.find(name)
            if tool:
                code, output, error = self.run([tool] + arguments)
                if code == 0:
                    return {words[1 if name == 'loginctl' else 0] for words in (line.split() for line in output.decode('utf-8', 'replace').splitlines())
                            if len(words) > (1 if name == 'loginctl' else 0)}
        return set()

    def find(self, name):
        for directory in self.programs:
            candidate = os.path.join(directory, name)
            if os.path.exists(candidate):
                try:
                    return self.trusted(candidate)
                except (Error, OSError):
                    return None
        return None

    def program(self, name):
        found = self.find(name)
        if not found:
            fail('A required server program is unavailable.', 'unsupported', name)
        return found

    def read(self, name, needed=True, strict=False):
        try:
            fd = os.open(self.path(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            if needed or (strict and not isinstance(error, FileNotFoundError)):
                fail('The server account files could not be read.')
            return b''
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(handle.fileno())
            data = handle.read(MAX_REQUEST + 1)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022 or len(data) > MAX_REQUEST:
            fail('The server account files could not be read.')
        return data

    def rows(self, name, fields, needed=True, data=None):
        result = []
        for line in (self.read(name, needed) if data is None else data).decode('utf-8', 'replace').split('\n'):
            parts = line.split(':')
            if line and not line.startswith(('#', '+', '-')) and len(parts) >= fields:
                result.append(parts)
        if len(result) > MAX_ACCOUNTS:
            fail('The server response is too large.')
        return result

    def minimum(self, key):
        match = re.search(r'^\s*' + key + r'\s+(\d{1,9})\s*$', self.read('/etc/login.defs', False).decode('utf-8', 'replace'), re.M)
        return int(match.group(1)) if match else 1000

    def require_complete(self):
        missing = [name for name in REQUIRED_PROGRAMS if not self.find(name)]
        if missing:
            hint = ' (apk add shadow)' if self.find('apk') and 'useradd' in missing else ''
            fail('Nito Users is not available on this server, because not all of its functions would work here. The detail names what is missing.',
                 'unsupported', ', '.join(missing) + hint)
        config = self.daemon and self.daemon.get('config')
        if not config or not config.startswith('/') or os.path.realpath(config) != os.path.realpath('/etc/ssh/sshd_config') or not self.sshd():
            fail('Nito Users works only when the OpenSSH server of this connection uses /etc/ssh/sshd_config. This server does not, or Nito could not verify it.',
                 'unsupported', printable(config or ''))

    def state(self):
        self.require_complete()
        raw = [self.read(name) for name in ('/etc/passwd', '/etc/group', '/etc/shadow')]
        passwd, groups, shadow = self.rows('/etc/passwd', 7, data=raw[0]), self.rows('/etc/group', 4, data=raw[1]), self.rows('/etc/shadow', 2, data=raw[2])
        snapshot = hashlib.sha256(b'\0'.join(raw)).hexdigest()
        admin = self.admin_groups()
        hashes = {row[0]: row[1] for row in shadow}
        names = {row[2]: row[0] for row in groups if row[2].isdigit()}
        uid_min, gid_min = self.minimum('UID_MIN'), self.minimum('GID_MIN')
        members = {}
        for row in groups:
            for member in filter(None, row[3].split(',')):
                members.setdefault(member, []).append(row[0])
        primaries = {row[3] for row in passwd}
        sshd = self.sshd() if any(row[0] == NO_SSH_GROUP for row in groups) else None
        blocked = {member for member in self.no_ssh_members(passwd, groups) if self.block_active(sshd, member)} if sshd else set()
        online = self.online()
        users = []
        for row in passwd:
            name, uid = row[0], row[2]
            if not uid.isdigit() or not row[3].isdigit():
                continue
            value = hashes.get(name, '*')
            password = 'empty' if value == '' else 'none' if value.lstrip('!') in ('', '*') else 'locked' if value.startswith('!') else 'set'
            own = sorted(set(members.get(name, [])))
            users.append({'name': name, 'uid': int(uid), 'full_name': row[4].split(',')[0], 'home': row[5], 'shell': row[6],
                          'primary_group': names.get(row[3], row[3]), 'groups': [group for group in own if group != NO_SSH_GROUP],
                          'password': password, 'ssh': name not in blocked,
                          'system': int(uid) < uid_min or int(uid) >= 65534,
                          'protected': int(uid) == 0 or name == self.login['user'],
                          'editable': bool(NAME.fullmatch(name)), 'online': name in online})
        shells = ['/bin/sh']
        for line in self.read('/etc/shells', False).decode('utf-8', 'replace').split('\n'):
            line = line.strip()
            if re.fullmatch(r'/[A-Za-z0-9_./+-]{1,120}', line) and line not in shells:
                shells.append(line)
        for nologin in ('/usr/sbin/nologin', '/sbin/nologin'):
            if os.path.exists(self.path(nologin)) and nologin not in shells:
                shells.append(nologin)
                break
        listed = [{'name': row[0], 'gid': int(row[2]), 'system': int(row[2]) < gid_min or int(row[2]) >= 65534,
                   'admin': row[0] in admin, 'removable': int(row[2]) >= gid_min and int(row[2]) < 65534
                   and row[2] not in primaries and not row[3] and row[0] not in admin and bool(NAME.fullmatch(row[0]))}
                  for row in groups if row[2].isdigit() and row[0] != NO_SSH_GROUP]
        self.read_now = {'admin': admin, 'admin_complete': getattr(self, 'admin_complete', True), 'gecos': {row[0]: row[4] for row in passwd}, 'no_ssh': self.no_ssh_members(passwd, groups),
                         'shadow': {row[0]: row[1] for row in shadow}}
        return {'ok': True, 'user': self.login['user'], 'snapshot': snapshot, 'users': users, 'groups': listed, 'shells': shells}

    def admin_groups(self):
        found = set(ADMIN_GROUPS)
        self.admin_complete = True
        files = ['/etc/sudoers', '/etc/doas.conf', '/usr/local/etc/doas.conf']

        def folder(name):
            try:
                return [name.rstrip('/') + '/' + entry for entry in sorted(os.listdir(self.path(name)))
                        if '.' not in entry and not entry.endswith('~')]
            except OSError:
                if os.path.lexists(self.path(name)):
                    self.admin_complete = False
                return []
        files += folder('/etc/sudoers.d')
        included, seen = set(), set()
        while files:
            name = files.pop(0)
            if name in seen:
                continue
            seen.add(name)
            if len(seen) > 256:
                self.admin_complete = False
                break
            if name in included and not os.path.lexists(self.path(name)):
                self.admin_complete = False
                continue
            try:
                text = self.read(name, False, True).decode('utf-8', 'replace')
            except Error:
                self.admin_complete = False
                continue
            for line in text.splitlines():
                include = re.match(r'\s*[@#]include(dir)?\s+(.+?)\s*$', line) if not name.endswith('doas.conf') else None
                if include:
                    target = include.group(2)
                    if len(target) > 1 and target[0] == target[-1] == '"':
                        target = target[1:-1]
                    if not target or '%' in target or '\\' in target:
                        self.admin_complete = False
                        continue
                    target = os.path.normpath(target if target.startswith('/') else os.path.join(os.path.dirname(name), target))
                    targets = folder(target) if include.group(1) else [target]
                    included.update(targets)
                    files += targets
                    continue
                line = line.split('#', 1)[0] if not line.lstrip().startswith(('#include', '#includedir')) else ''
                found.update(re.findall(r'%([A-Za-z_][A-Za-z0-9_.-]{0,31})', line))
                if re.match(r'\s*permit\b', line):
                    found.update(re.findall(r'(?:^|\s):([A-Za-z_][A-Za-z0-9_.-]{0,31})', line))
        return found

    @staticmethod
    def no_ssh_members(passwd, groups):
        row = next((row for row in groups if row[0] == NO_SSH_GROUP), None)
        if not row:
            return []
        return sorted(set(filter(None, row[3].split(','))) | {entry[0] for entry in passwd if entry[3] == row[2]})

    def step(self, arguments, data=None):
        code, output, error = self.run(arguments, data)
        if code != 0:
            fail('The server refused the account change.', 'refused', printable(error or output))

    def sshd(self):
        for directory in self.daemons:
            if os.path.exists(os.path.join(directory, 'sshd')):
                try:
                    return self.trusted(os.path.join(directory, 'sshd'))
                except (Error, OSError):
                    return None
        return None

    def spec(self, user):
        def address(value):
            try:
                return str(ipaddress.ip_address(str(value).split('%')[0]))
            except ValueError:
                return None
        client, server, port = address(self.login.get('client')), address(self.login.get('server')), str(self.login.get('port', ''))
        parts = ['user=' + user, 'host=' + (client or 'localhost'), 'addr=' + (client or '192.0.2.1')]
        if server:
            parts.append('laddr=' + server)
        if port.isdigit() and 0 < int(port) < 65536:
            parts.append('lport=' + port)
        return ','.join(parts)

    def source_rules(self, keywords):
        seen = []

        def scan(name, inherited, depth):
            if depth > 16 or len(seen) > 256:
                return True
            seen.append(name)
            try:
                text = self.read(name, True).decode('utf-8', 'replace')
            except Error:
                return True
            sourced = inherited
            for line in text.splitlines():
                words = re.split(r'[\s=]+', line.strip())
                if not words[0] or words[0].startswith('#'):
                    continue
                key = words[0].lower()
                if key == 'match':
                    criteria = [word.lower() for word in words[1::2]]
                    sourced = inherited or any(word not in ('all', 'user', 'group') for word in criteria)
                elif key == 'include':
                    for pattern in words[1:]:
                        pattern = pattern if pattern.startswith('/') else '/etc/ssh/' + pattern
                        for found in sorted(glob.glob(self.path(pattern))):
                            if scan('/' + os.path.relpath(found, self.root).lstrip('/'), sourced, depth + 1):
                                return True
                elif sourced and key in keywords:
                    return True
            return False
        return scan('/etc/ssh/sshd_config', False, 0)

    def block_active(self, sshd, user='nito-users-probe'):
        if not isinstance(user, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?', user):
            return False
        if user != 'nito-users-probe' and self.source_rules(('denygroups',)):
            return False
        code, output, error = self.run([sshd, '-T', '-C', self.spec(user)])
        return code == 0 and re.search(r'^denygroups\s+(?:.*\s)?' + re.escape(NO_SSH_GROUP) + r'(?:\s|$)', output.decode('utf-8', 'replace'), re.M | re.I) is not None

    def ssh_allows(self, user, groups):
        sshd = self.sshd()
        if not sshd or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?', user):
            return False
        code, output, error = self.run([sshd, '-T', '-C', self.spec(user)])
        if code != 0:
            return False
        rules = {}
        for line in output.decode('utf-8', 'replace').splitlines():
            words = line.split()
            if words and words[0].lower() in ('allowusers', 'denyusers', 'allowgroups', 'denygroups'):
                rules.setdefault(words[0].lower(), []).extend(item for word in words[1:] for item in word.split(','))

        def matched(names, pattern):
            negated = pattern.startswith('!')
            pattern = pattern[1:] if negated else pattern
            hit = any(fnmatch.fnmatchcase(value, pattern) for value in names)
            return (-1 if negated else 1) if hit else 0

        def judge(names, key, allow):
            patterns = rules.get(key, [])
            if not patterns:
                return True
            results = [matched(names, pattern.split('@', 1)[0] if key.endswith('users') else pattern) for pattern in patterns]
            if allow:
                return 1 in results and -1 not in results
            return 1 not in results

        groups = [group for group in groups if group]
        return judge([user], 'denyusers', False) and judge([user], 'allowusers', True) \
            and judge(groups, 'denygroups', False) and judge(groups, 'allowgroups', True)

    def write_new(self, path, data, mode):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    def ensure_block(self, name=None):
        sshd = self.sshd()
        if not sshd:
            fail('SSH access cannot be blocked on this server: the OpenSSH configuration did not accept the rule of Nito Users, and nothing was changed.')
        if not any(row[0] == NO_SSH_GROUP for row in self.rows('/etc/group', 4)):
            self.step([self.program('groupadd'), '-r', NO_SSH_GROUP])
        if self.block_active(sshd):
            if name is not None and not self.block_active(sshd, name):
                fail('SSH access cannot be blocked on this server: the OpenSSH configuration did not accept the rule of Nito Users, and nothing was changed.', 'unsupported', name)
            return
        others = [member for member in getattr(self, 'read_now', {}).get('no_ssh', []) if member != name]
        if others:
            fail('Blocking SSH would also block other accounts that are already in the group nito-nossh. The detail names them.',
                 'refused', ', '.join(others[:20]))
        main, folder = self.path('/etc/ssh/sshd_config'), self.path('/etc/ssh/sshd_config.d')
        original = self.read('/etc/ssh/sshd_config')
        before_match = re.split(r'^\s*Match\s', original.decode('utf-8', 'replace'), maxsplit=1, flags=re.M | re.I)[0]
        included = os.path.isdir(folder) and not os.path.islink(folder) and re.search(
            r'^\s*Include\s+(?:/etc/ssh/)?sshd_config\.d/\*\.conf\s*$', before_match, re.M | re.I) is not None
        info = os.stat(main, follow_symlinks=False)
        dropin, temporary = os.path.join(folder, '00-nito-users.conf'), main + '.nito-' + secrets.token_hex(8)

        made = []

        def undo():
            if included:
                if made and os.path.lexists(dropin):
                    os.unlink(dropin)
            elif not made:
                return
            else:
                self.write_new(temporary, original, stat.S_IMODE(info.st_mode))
                os.chown(temporary, info.st_uid, info.st_gid)
                os.replace(temporary, main)

        try:
            if included:
                self.write_new(dropin, BLOCK.encode(), 0o600)
                made.append(dropin)
            else:
                self.write_new(temporary, BLOCK.encode() + original, stat.S_IMODE(info.st_mode))
                os.chown(temporary, info.st_uid, info.st_gid)
                os.replace(temporary, main)
                made.append(main)
            code, output, error = self.run([sshd, '-t'])
            if code != 0 or not self.block_active(sshd) or (name is not None and not self.block_active(sshd, name)):
                undo()
                fail('SSH access cannot be blocked on this server: the OpenSSH configuration did not accept the rule of Nito Users, and nothing was changed.', 'unsupported', printable(error))
            if not self.reload(sshd):
                undo()
                fail('SSH access cannot be blocked on this server: the OpenSSH configuration did not accept the rule of Nito Users, and nothing was changed.', 'unsupported', 'sshd reload')
        except OSError:
            try:
                undo()
            except OSError:
                pass
            fail('SSH access cannot be blocked on this server: the OpenSSH configuration did not accept the rule of Nito Users, and nothing was changed.')

    def reload(self, sshd):
        pid = self.daemon and self.daemon.get('pid')
        try:
            if isinstance(pid, int) and pid > 1 and os.path.realpath('/proc/%d/exe' % pid) == sshd:
                os.kill(pid, signal.SIGHUP)
                return True
        except OSError:
            pass
        return False

    def home_base(self):
        try:
            text = self.read('/etc/default/useradd', False) or ''
        except (Error, OSError):
            text = ''
        if isinstance(text, bytes):
            text = text.decode('utf-8', 'replace')
        for line in text.splitlines():
            if line.startswith('HOME='):
                value = line[5:].strip().strip('"\'')
                if value.startswith('/'):
                    return value
        return '/home'

    def install_key(self, name, key):
        entry = next((row for row in self.rows('/etc/passwd', 7) if row[0] == name), None)
        if not entry or not entry[5].startswith('/'):
            fail('The server operation could not be completed safely.')
        uid, gid = int(entry[2]), int(entry[3])
        home = os.open(self.path(entry[5]), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if os.fstat(home).st_uid != uid:
                fail('The server operation could not be completed safely.')
            try:
                os.mkdir('.ssh', 0o700, dir_fd=home)
            except FileExistsError:
                pass
            folder = os.open('.ssh', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=home)
            try:
                if os.fstat(folder).st_uid not in (0, uid):
                    fail('The server operation could not be completed safely.')
                os.fchown(folder, uid, gid)
                os.fchmod(folder, 0o700)
                fd = os.open('authorized_keys', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
                with os.fdopen(fd, 'wb') as handle:
                    os.fchown(handle.fileno(), uid, gid)
                    handle.write(key.encode() + b'\n')
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(folder)
        finally:
            os.close(home)
        restorecon = self.find('restorecon')
        if restorecon:
            self.run([restorecon, '-R', os.path.join(entry[5], '.ssh')])

    def checked(self, request, state):
        action = request.get('action')
        if not isinstance(action, dict) or not isinstance(action.get('kind'), str) or request.get('snapshot') != state['snapshot']:
            fail('The accounts on the server changed. Nito read them again; check and repeat the change.', 'changed')
        name = action.get('name')
        if not isinstance(name, str) or not NAME.fullmatch(name) or name == NO_SSH_GROUP:
            fail('Use 1 to 32 characters for the name: lowercase letters, digits, hyphen or underscore, starting with a letter or underscore.', 'invalid')
        return action, name

    def save_user(self, action, name, state):
        users = {user['name']: user for user in state['users']}
        groups = {group['name'] for group in state['groups']}
        new, current = action.get('new') is True, users.get(name)
        if new == bool(current):
            fail('The accounts on the server changed. Nito read them again; check and repeat the change.', 'changed')
        full_name, shell, wanted = action.get('full_name', ''), action.get('shell'), action.get('groups')
        password, locked, ssh, key = action.get('password'), action.get('locked'), action.get('ssh'), action.get('key')
        if (not isinstance(full_name, str) or len(full_name) > 120 or re.search(r'[\x00-\x1f\x7f:,=]', full_name)
                or (shell not in state['shells'] and not (current and shell == current['shell']))
                or not isinstance(wanted, list) or len(wanted) > 256
                or any(not isinstance(group, str) or group not in groups for group in wanted)
                or not isinstance(ssh, bool) or (locked is not None and not isinstance(locked, bool))
                or (password is not None and (not isinstance(password, str) or not 1 <= len(password) <= 256
                                              or re.search(r'[\x00-\x1f\x7f]', password)))
                or (key is not None and (not new or not isinstance(key, str) or len(key) > MAX_KEY or not KEY.fullmatch(key)))):
            fail('The requested account change is invalid.', 'invalid')
        if key is not None:
            try:
                blob = base64.b64decode(KEY.fullmatch(key).group(2), validate=True)
                if blob[4:4 + int.from_bytes(blob[:4], 'big')].decode('ascii') != KEY.fullmatch(key).group(1):
                    raise ValueError()
            except (ValueError, UnicodeError):
                fail('The requested account change is invalid.', 'invalid')
        wanted = sorted(set(wanted))
        if current:
            if not current['editable'] or current['uid'] == 0:
                fail('Blocked in Nito Users: root cannot be changed, system accounts cannot be deleted, and the account you are logged in with keeps its administrator rights, shell, lock state and SSH access.', 'blocked')
            if current['protected'] and (shell != current['shell'] or not ssh or locked is True
                                         or any(group in self.read_now['admin'] and group not in wanted for group in current['groups'])):
                fail('Blocked in Nito Users: root cannot be changed, system accounts cannot be deleted, and the account you are logged in with keeps its administrator rights, shell, lock state and SSH access.', 'blocked')
            if current['protected'] and set(wanted) != set(current['groups']):
                if not self.read_now.get('admin_complete', True) and any(group not in wanted for group in current['groups']):
                    fail('Blocked in Nito Users: root cannot be changed, system accounts cannot be deleted, and the account you are logged in with keeps its administrator rights, shell, lock state and SSH access.', 'blocked', 'sudoers')
                if not self.ssh_allows(name, [current['primary_group']] + current['groups']) \
                        or not self.ssh_allows(name, [current['primary_group']] + wanted):
                    fail('Blocked in Nito Users: root cannot be changed, system accounts cannot be deleted, and the account you are logged in with keeps its administrator rights, shell, lock state and SSH access.', 'blocked', 'sshd')
        if not ssh:
            self.ensure_block(name)
        target = sorted(wanted + ([] if ssh else [NO_SSH_GROUP]))
        if new:
            if os.path.lexists(self.path(os.path.join(self.home_base(), name))):
                fail('A home folder for this name already exists on the server. Remove it or choose another name.', 'refused')
            self.step([self.program('useradd'), '-m', '-c', full_name, '-s', shell] + (['-G', ','.join(target)] if target else []) + ['--', name])
            try:
                if password is not None:
                    self.step([self.program('chpasswd')], (name + ':' + password + '\n').encode())
                if key is not None:
                    self.install_key(name, key)
                if not ssh and not self.block_active(self.sshd(), name):
                    fail('SSH access cannot be blocked on this server: the OpenSSH configuration did not accept the rule of Nito Users, and nothing was changed.', 'unsupported', name)
            except (Error, OSError) as error:
                removed = self.run([self.program('userdel'), '-r', '--', name])[0] == 0
                if not removed or any(row[0] == name for row in self.rows('/etc/passwd', 7)):
                    self.run([self.program('passwd'), '-l', name])
                    self.run([self.program('usermod'), '-G', '', '--', name])
                    fail('The server operation could not be completed safely.', 'uncertain', name)
                fail('The account could not be completed and was removed again.', 'refused', getattr(error, 'detail', ''))
            return
        have = sorted(set(current['groups']) | (set() if current['ssh'] else {NO_SSH_GROUP}))
        gecos = self.read_now['gecos'].get(name, '')
        comment = full_name + gecos[len(gecos.split(',')[0]):]
        arguments = (['-c', comment] if full_name != current['full_name'] else []) + (['-s', shell] if shell != current['shell'] else []) \
            + (['-G', ','.join(target)] if target != have else [])
        if arguments:
            self.step([self.program('usermod')] + arguments + ['--', name])
            if current['protected'] and target != have and not self.ssh_allows(name, [current['primary_group']] + wanted):
                code = self.run([self.program('usermod'), '-G', ','.join(have), '--', name])[0]
                if code != 0:
                    fail('The server operation could not be completed safely.', 'uncertain', name)
                fail('Blocked in Nito Users: root cannot be changed, system accounts cannot be deleted, and the account you are logged in with keeps its administrator rights, shell, lock state and SSH access.', 'blocked', 'sshd')
        if password is not None:
            self.step([self.program('chpasswd')], (name + ':' + password + '\n').encode())
        after = 'set' if password is not None else current['password']
        if locked is True and after == 'set':
            if self.run([self.program('passwd'), '-l', name])[0] != 0:
                self.run([self.program('usermod'), '-L', '--', name])
            value = next((row[1] for row in self.rows('/etc/shadow', 2) if row[0] == name), '')
            if not value.startswith('!'):
                fail('The server operation could not be completed safely.', 'uncertain', name)
        elif locked is False and after == 'locked':
            self.step([self.program('passwd'), '-u', name])
        if not ssh and not self.block_active(self.sshd(), name):
            fail('The server operation could not be completed safely.', 'uncertain', name)

    def apply(self, request):
        state = self.state()
        action, name = self.checked(request, state)
        kind = action['kind']
        users = {user['name']: user for user in state['users']}
        groups = {group['name']: group for group in state['groups']}
        if kind == 'save_user':
            self.save_user(action, name, state)
        elif kind == 'delete_user':
            current = users.get(name)
            if not current or not isinstance(action.get('remove_home'), bool):
                fail('The accounts on the server changed. Nito read them again; check and repeat the change.', 'changed')
            if current['protected'] or current['system'] or not current['editable']:
                fail('Blocked in Nito Users: root cannot be changed, system accounts cannot be deleted, and the account you are logged in with keeps its administrator rights, shell, lock state and SSH access.', 'blocked')
            self.step([self.program('userdel')] + (['-r'] if action['remove_home'] else []) + ['--', name])
        elif kind == 'create_group':
            if name in groups:
                fail('The accounts on the server changed. Nito read them again; check and repeat the change.', 'changed')
            self.step([self.program('groupadd'), '--', name])
        elif kind == 'delete_group':
            if name not in groups:
                fail('The accounts on the server changed. Nito read them again; check and repeat the change.', 'changed')
            if not groups[name]['removable']:
                fail('Blocked in Nito Users: only empty groups that are not a system, administrator or primary group can be deleted.', 'blocked')
            self.step([self.program('groupdel'), '--', name])
        else:
            fail('The requested account change is invalid.', 'invalid')
        return self.state()

def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ['LC_ALL'] = 'C'
    os.environ['LANG'] = 'C'
    users = None
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            fail('The server management request is too large.')
        request = json.loads(raw)
        if not isinstance(request, dict) or request.get('op') not in ('inspect', 'apply'):
            fail('The server management request is invalid.')
        login = context()
        if os.geteuid() != 0:
            response = elevate(request, login)
        else:
            request.pop('sudoPassword', None)
            users = Users(login)
            response = users.state() if request['op'] == 'inspect' else users.apply(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code, 'detail': error.detail}
        if users is not None and error.code in ('refused', 'changed', 'blocked'):
            try:
                response['state'] = users.state()
            except (Error, OSError, ValueError):
                pass
    except (OSError, ValueError, KeyError, TypeError):
        response = {'ok': False, 'error': 'The server operation could not be completed safely.', 'code': 'denied'}
    output = encoded(response)
    if len(output) > MAX_REQUEST:
        output = encoded({'ok': False, 'error': 'The server response is too large.', 'code': 'unsupported'})
    sys.stdout.buffer.write(output + b'\n')
    sys.stdout.buffer.flush()

if __name__ == '__main__':
    main()
