import base64
from collections import Counter
import errno
import fcntl
import fnmatch
import glob
import hashlib
import ipaddress
import json
import math
import os
import pathlib
import pwd
import re
import resource
import secrets
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

MAX_REQUEST = 2 * 1024 * 1024
MAX_FILE = 256 * 1024
MAX_TOTAL = 1024 * 1024
MAX_CONFIG = 2 * 1024 * 1024
MAX_STATE = 16 * 1024 * 1024
LEASE = 300
STATE_ROOT = '/var/lib/nito-server-keys'

class Error(Exception):
    def __init__(self, message, code='unsupported'):
        super().__init__(message)
        self.code = code

def fail(message, code='unsupported'):
    raise Error(message, code)

def digest(data):
    return hashlib.sha256(data).hexdigest()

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

def config_parts(line):
    match = re.match(r'^\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*)?(.*)$', line)
    if not match:
        return []
    try:
        return [match.group(1)] + shlex.split(match.group(2), comments=True)
    except ValueError:
        fail('The SSH configuration could not be parsed safely.')

def command(arguments, data=None, timeout=15):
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

def text(data):
    try:
        value = data.decode('utf-8')
    except UnicodeError:
        fail('A server key or configuration file is not valid UTF-8.')
    if '\x00' in value:
        fail('A server key or configuration file contains a zero byte.')
    return value

def safe_path(path):
    if not isinstance(path, str) or not path.startswith('/') or len(path) > 8192:
        fail('A configured server path is unsupported.')
    if any(ord(ch) < 32 for ch in path) or any(part in ('.', '..') for part in path.split('/')):
        fail('A configured server path is unsafe.')
    return os.path.normpath(path)

def stamp(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
            info.st_size, info.st_mtime_ns, info.st_ctime_ns]

def attributes(fd):
    result = {}
    try:
        names = os.listxattr(fd)
        for name in names:
            if name in ('security.ima', 'security.evm'):
                fail('Integrity-protected server files cannot be edited safely.')
            result[name] = base64.b64encode(os.getxattr(fd, name)).decode('ascii')
    except OSError as error:
        if error.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
            fail('Server file security attributes could not be inspected.', 'denied')
    return result

def selinux_enabled():
    try:
        mode = pathlib.Path('/sys/fs/selinux/enforce').read_text().strip()
    except FileNotFoundError:
        return False
    except OSError:
        fail('The server SELinux state could not be determined safely.')
    if mode not in ('0', '1'):
        fail('The server SELinux state could not be determined safely.')
    return True

def label_created(fd, path):
    if not selinux_enabled():
        return
    executable = shutil.which('matchpathcon')
    if not executable:
        fail('SELinux labeling tools are required to create server files safely.')
    code, output, error = command([executable, '-n', path])
    if code or not output.strip() or b'\x00' in output or len(output) > 4096:
        fail('The SELinux context for a server path could not be determined.')
    os.setxattr(fd, 'security.selinux', output.strip() + b'\x00')

def parent_fd(path, user_uid, create=False, user_gid=None, created=None):
    path = safe_path(path)
    parts = path.split('/')[1:-1]
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    current = ''
    try:
        for part in parts:
            current += '/' + part
            try:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    os.close(fd)
                    return None
                os.mkdir(part, 0o700, dir_fd=fd)
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.fchown(following, user_uid, user_gid)
                label_created(following, current)
                os.fsync(following)
                os.fsync(fd)
                if created is not None:
                    created.append(current)
            info = os.fstat(following)
            sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
            if info.st_uid not in (0, user_uid, os.geteuid()) or (info.st_mode & 0o022 and not sticky):
                os.close(following)
                fail('A server path has unsafe ownership or permissions: ' + current)
            os.close(fd)
            fd = following
        return fd
    except Exception:
        os.close(fd)
        raise

def read_file(path, user_uid, maximum=MAX_FILE):
    fd = parent_fd(path, user_uid)
    if fd is None:
        return {'path': path, 'exists': False, 'content': '', 'digest': digest(b''),
                'stamp': None, 'attributes': {}}
    try:
        try:
            target = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        except FileNotFoundError:
            return {'path': path, 'exists': False, 'content': '', 'digest': digest(b''),
                    'stamp': None, 'attributes': {}}
        except OSError as error:
            if error.errno == errno.ELOOP:
                fail('Symbolic links and shared or clustered authorization files are unsupported: ' + path)
            raise
        try:
            info = os.fstat(target)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in (0, user_uid, os.geteuid()):
                fail('A server file is not an independent regular file: ' + path)
            if info.st_mode & 0o022 or info.st_size > maximum:
                fail('A server file is too large or has unsafe permissions: ' + path)
            data = bytearray()
            while len(data) <= maximum:
                part = os.read(target, min(65536, maximum + 1 - len(data)))
                if not part:
                    break
                data.extend(part)
            if len(data) > maximum or stamp(os.fstat(target)) != stamp(info):
                fail('A server file changed during inspection.', 'changed')
            return {'path': path, 'exists': True, 'content': text(bytes(data)), 'digest': digest(data),
                    'stamp': stamp(info), 'attributes': attributes(target), 'uid': info.st_uid,
                    'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode)}
        finally:
            os.close(target)
    finally:
        os.close(fd)

def same_file(before, after, pending=False):
    if before['exists'] != after['exists'] or before['digest'] != after['digest']:
        return False
    if not before['exists']:
        return True
    left, right = before['stamp'], after['stamp']
    return left[:7] == right[:7] and (pending or left[7] == right[7]) and before['attributes'] == after['attributes']

def public_key(line):
    parts = line.split(None, 2)
    if len(parts) < 2 or not re.fullmatch(r'(?:ssh-|ecdsa-|sk-)[A-Za-z0-9@._+-]{1,100}', parts[0]):
        return False
    try:
        raw = base64.b64decode(parts[1], validate=True)
        size = struct.unpack('>I', raw[:4])[0]
        return 0 < size <= 128 and raw[4:4 + size].decode('ascii') == parts[0] and len(raw) > size + 4
    except (ValueError, UnicodeError, struct.error):
        return False

def key_lines(value):
    return (value[:-1] if value.endswith('\n') else value).split('\n') if value else []

def authentication_policy(settings):
    if any(settings.get(key) not in ('yes', 'no') for key in ('passwordauthentication', 'kbdinteractiveauthentication', 'pubkeyauthentication', 'permitemptypasswords')) or not settings.get('authenticationmethods', '').strip():
        fail('The effective SSH authentication policy cannot be detected safely.')

def account_policy(graph):
    protected = {'passwordauthentication', 'kbdinteractiveauthentication', 'challengeresponseauthentication', 'skeyauthentication',
                 'pubkeyauthentication', 'permitemptypasswords', 'authenticationmethods', 'permitrootlogin',
                 'authorizedkeysfile', 'authorizedkeyscommand', 'authorizedkeyscommanduser', 'trustedusercakeys',
                 'authorizedprincipalsfile', 'authorizedprincipalscommand', 'authorizedprincipalscommanduser',
                 'pubkeyacceptedalgorithms', 'pubkeyacceptedkeytypes', 'pubkeyauthoptions', 'revokedkeys'}
    for source in graph['files'].values():
        matched, known = False, True
        for line in key_lines(source['content']):
            parts = config_parts(line)
            if not parts:
                continue
            key = parts[0].lower()
            if key == 'match':
                matched = True
                known = (len(parts) == 2 and parts[1].lower() == 'all' or len(parts) == 3 and parts[1].lower() == 'user' and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*\$?', parts[2]) is not None)
            elif key == 'include' and matched or key in protected and not known:
                fail('Conditional SSH authentication rules prevent verifying access for this account from every address.')

def key_plan(before, desired, carried=()):
    if not isinstance(desired, str) or len(desired.encode('utf-8')) > MAX_FILE or '\x00' in desired:
        fail('The requested key file is invalid.')
    old = set(key_lines(before))
    additions = []
    for line in key_lines(desired):
        if line not in old and line.strip():
            if line not in carried and line.rstrip('\r') != '# Nito' and not public_key(line):
                fail('New server entries must be valid public keys without authorization options.')
            if line not in additions:
                additions.append(line)
    staged = before
    if additions:
        if staged and not staged.endswith('\n'):
            staged += '\n'
        staged += '\n'.join(additions) + '\n'
    if len(staged.encode('utf-8')) > MAX_FILE:
        fail('The staged key file would be too large.')
    return staged

def authentication_blob(line, allow_ca=False):
    if line.lstrip().startswith('#'):
        return None
    lexer = shlex.shlex(line, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ''
    try:
        first, second = next(lexer), next(lexer)
        if public_key(first + ' ' + second):
            algorithm, blob = first, second
        else:
            if not allow_ca and re.search(r'(?:^|,)cert-authority(?:,|$)', first):
                return None
            algorithm, blob = second, next(lexer)
            if not public_key(algorithm + ' ' + blob):
                return None
        if not allow_ca and '-cert-v01@openssh.com' in algorithm:
            return None
        return base64.b64decode(blob, validate=True)
    except (ValueError, StopIteration):
        return None

def process_info(pid):
    root = '/proc/' + str(pid)
    try:
        executable = os.readlink(root + '/exe')
        raw = pathlib.Path(root + '/cmdline').read_bytes()
        status = pathlib.Path(root + '/stat').read_text()
        start = status[status.rfind(')') + 2:].split()[19]
        uid = os.stat(root).st_uid
    except (OSError, IndexError):
        fail('The SSH server process could not be identified safely.')
    return {'pid': pid, 'executable': executable, 'start': start, 'uid': uid,
            'arguments': [text(value) for value in raw.split(b'\0') if value]}

def daemon_arguments(info):
    values = info['arguments']
    flattened = False
    if len(values) == 1 and values[0].startswith('sshd: '):
        title = values[0][6:]
        if ' [listener]' not in title:
            fail('The running SSH server arguments cannot be reproduced safely.')
        title = title.split(' [listener]', 1)[0]
        try:
            values = shlex.split(title)
        except ValueError:
            fail('The running SSH server arguments cannot be reproduced safely.')
        flattened = True
    if not values:
        fail('The running SSH server has no readable command line.')
    result, config = [], '/etc/ssh/sshd_config'
    index = 1
    while index < len(values):
        value = values[index]
        index += 1
        if value in ('-D', '-e', '-q', '-4', '-6'):
            continue
        if value in ('-d', '-dd', '-ddd', '-i'):
            fail('Debug or inetd SSH server mode is unsupported.')
        if value[:2] not in ('-f', '-o', '-p', '-h', '-c', '-g', '-u', '-E'):
            fail('An SSH server command-line option is unsupported: ' + value)
        option = value[:2]
        if len(value) == 2:
            if index == len(values):
                fail('An SSH server option is incomplete.')
            argument = values[index]
            index += 1
        else:
            argument = value[2:]
        if option == '-o' and flattened:
            name, separator, algorithms = argument.partition('=')
            if name.lower() not in ('ciphers', 'macs', 'kexalgorithms', 'hostkeyalgorithms',
                    'casignaturealgorithms', 'pubkeyacceptedalgorithms', 'pubkeyacceptedkeytypes',
                    'hostbasedacceptedalgorithms', 'hostbasedacceptedkeytypes', 'gssapikexalgorithms') or not separator or not re.fullmatch(r'[+^\-]?[A-Za-z0-9@._*?!\-]+(?:,[A-Za-z0-9@._*?!\-]+)*', algorithms):
                fail('Flattened SSH server command-line overrides are unsupported.')
        if option == '-f':
            config = safe_path(argument)
        if option == '-o' and config_parts(argument) and config_parts(argument)[0].lower() == 'include':
            fail('Command-line SSH Include directives are unsupported.')
        if option != '-E':
            result.extend((option, argument))
    if '-f' not in result:
        result.extend(('-f', config))
    return config, result

def listening_sockets(connection):
    result = set()
    wanted = ipaddress.ip_address(connection['server'])
    for filename, ipv6 in (('/proc/net/tcp', False), ('/proc/net/tcp6', True)):
        try:
            lines = pathlib.Path(filename).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != '0A':
                continue
            address, port = parts[1].split(':')
            if int(port, 16) != connection['server_port']:
                continue
            raw = bytes.fromhex(address)
            if ipv6:
                raw = b''.join(raw[index:index + 4][::-1] for index in range(0, 16, 4))
            else:
                raw = raw[::-1]
            bound = ipaddress.ip_address(raw)
            if bound.is_unspecified or bound == wanted or getattr(bound, 'ipv4_mapped', None) == wanted:
                result.add('socket:[' + parts[9] + ']')
    return result

def owned_listeners(pid, connection):
    wanted = listening_sockets(connection)
    result = set()
    try:
        names = os.listdir('/proc/' + str(pid) + '/fd')
        for name in names:
            try:
                target = os.readlink('/proc/' + str(pid) + '/fd/' + name)
                if target in wanted:
                    result.add(target)
            except OSError:
                continue
    except OSError:
        return set()
    return result

def steady_title(arguments):
    if len(arguments) == 1 and arguments[0].startswith('sshd: ') and ' [listener]' in arguments[0]:
        return [arguments[0].split(' [listener]', 1)[0] + ' [listener]']
    return arguments

def find_daemon(connection):
    sockets = listening_sockets(connection)
    candidates = []
    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue
        try:
            if not any(os.readlink('/proc/' + name + '/fd/' + fd) in sockets
                       for fd in os.listdir('/proc/' + name + '/fd')):
                continue
            info = process_info(int(name))
            if os.path.basename(info['executable']) != 'sshd' or info['uid'] != 0:
                continue
            executable = os.stat(info['executable'])
            if executable.st_uid != 0 or executable.st_mode & 0o022:
                continue
            info['arguments'] = steady_title(info['arguments'])
            candidates.append(info)
        except (OSError, Error):
            continue
    if len(candidates) != 1:
        fail('The active SSH listener or its configuration is ambiguous.')
    info = candidates[0]
    config, arguments = daemon_arguments(info)
    return {'process': info, 'config': config, 'arguments': arguments}

def config_graph(path, uid):
    files, patterns = {}, {}
    total = 0

    def visit(filename, depth):
        nonlocal total
        if depth > 12 or len(files) >= 128:
            fail('The SSH configuration include graph is too large.')
        filename = safe_path(filename)
        if filename in files:
            return
        item = read_file(filename, uid, MAX_CONFIG)
        if not item['exists']:
            fail('The active SSH configuration file is missing.')
        if item['uid'] != os.geteuid():
            fail('The SSH configuration is not owned by the privileged account.')
        total += len(item['content'].encode('utf-8'))
        if total > MAX_CONFIG:
            fail('The SSH configuration include graph is too large.')
        files[filename] = item
        for line in item['content'].splitlines():
            if line.rstrip().endswith('\\'):
                fail('Continued SSH configuration lines are unsupported.')
            parts = config_parts(line)
            if not parts:
                continue
            if parts[0].lower() != 'include':
                continue
            for pattern in parts[1:]:
                if any(ch in pattern for ch in '~$%'):
                    fail('An SSH include path uses an unsupported expansion.')
                if not pattern.startswith('/'):
                    pattern = '/etc/ssh/' + pattern
                pattern = safe_path(pattern)
                matches = sorted(glob.glob(pattern))
                if len(matches) > 128:
                    fail('An SSH configuration include pattern matches too many files.')
                patterns[pattern] = matches
                for match in matches:
                    visit(match, depth + 1)

    visit(path, 0)
    return {'files': files, 'patterns': patterns}

def graph_identity(graph):
    return digest(encoded({'files': {path: [value['digest'], value['stamp']] for path, value in graph['files'].items()},
                           'patterns': graph['patterns']}))

def context():
    supplied = globals().get('__nito_context__')
    if supplied is not None:
        return supplied
    account = pwd.getpwuid(os.getuid())
    raw = os.environ.get('SSH_CONNECTION', '').split()
    if len(raw) != 4:
        fail('An authenticated SSH connection context is required.')
    try:
        connection = {'client': str(ipaddress.ip_address(raw[0])), 'client_port': int(raw[1]),
                      'server': str(ipaddress.ip_address(raw[2])), 'server_port': int(raw[3])}
    except ValueError:
        fail('The SSH connection context is invalid.')
    if not all(0 < connection[key] < 65536 for key in ('client_port', 'server_port')):
        fail('The SSH connection ports are invalid.')
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*\$?', account.pw_name):
        fail('This server account name cannot be managed safely.')
    return {'uid': account.pw_uid, 'gid': account.pw_gid, 'user': account.pw_name,
            'home': safe_path(account.pw_dir), 'connection': connection,
            'boot_id': pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()}

def source_code():
    source = globals().get('__nito_source__')
    if not isinstance(source, str):
        source = pathlib.Path(__file__).read_text()
    if len(source.encode('utf-8')) > 90112:
        fail('The remote management helper is too large.')
    return source

def elevate(request, login):
    sudo = next((trusted_program(path) for path in ('/usr/bin/sudo', '/bin/sudo', '/usr/local/bin/sudo') if os.path.exists(path)), None)
    doas = None if sudo else next((trusted_program(path) for path in ('/usr/bin/doas', '/bin/doas', '/usr/local/bin/doas') if os.path.exists(path)), None)
    if not sudo and not doas:
        fail('Root access or sudo is required to manage this SSH server.', 'no_sudo')
    python = trusted_program(sys.executable)
    password = request.pop('sudoPassword', None)
    if password is not None and (not isinstance(password, str) or len(password) > 1024 or any(ch in password for ch in '\r\n\x00')):
        fail('The sudo password is invalid.', 'denied')
    source = source_code()
    marker = ('NITO-ROOT-' + secrets.token_hex(16) + '\n').encode()
    wrapper = ('import os,sys;os.geteuid()==0 or sys.exit(127);sys.stdout.buffer.write(' + repr(marker)
        + ');sys.stdout.buffer.flush();__nito_source__=' + repr(source) + ';__nito_context__='
        + repr(login) + ';exec(compile(__nito_source__,"<nito-server-keys>","exec"))')
    if len(wrapper.encode('utf-8')) > 122880:
        fail('The privileged helper argument is too large.')
    payload = encoded(request)

    def invoke(arguments, data):
        try:
            code, output, error = command(arguments, data, 65)
        except Error:
            fail('The privileged server operation could not be confirmed. Check server recovery before retrying changes.', 'uncertain')
        if output.startswith(marker):
            try:
                response = json.loads(output[len(marker):])
                if isinstance(response, dict) and isinstance(response.get('ok'), bool):
                    return response, b''
            except (ValueError, UnicodeError):
                pass
            fail('The privileged server operation ended without a confirmed result. Check server recovery before retrying.', 'uncertain')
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
        fail('Administrator permission to run the server management helper was denied.', 'no_sudo')
    if password is None:
        fail('Administrator authentication is required before changes can be made.', 'needs_sudo')
    response, error = invoke([sudo, '-S', '-k', '-p', '', '--', python, '-I', '-c', wrapper],
                             password.encode('utf-8') + b'\n' + payload)
    password = None
    if response is not None:
        return response
    if any(words in error for words in (b'is not in the sudoers file', b'is not allowed to run sudo', b'may not run sudo')):
        fail('Root access or sudo is required to manage this SSH server.', 'no_sudo')
    fail('Administrator authentication or permission was denied.', 'denied')

class Runtime:
    def __init__(self, login, daemon=None, state_root=STATE_ROOT, guard_launcher=None):
        self.login = login
        self.uid, self.gid, self.home = login['uid'], login['gid'], login['home']
        self.daemon = daemon if daemon is not None else find_daemon(login['connection'])
        self.state_root = safe_path(state_root)
        self.guard_launcher = guard_launcher

    def daemon_check(self):
        actual = process_info(self.daemon['process']['pid'])
        expected = self.daemon['process']
        if any(actual[key] != expected[key] for key in ('pid', 'start', 'executable', 'uid')):
            fail('The SSH server process changed. Start again.', 'changed')

    def sshd(self, testing=False, alternate=None):
        arguments = list(self.daemon['arguments'])
        if alternate is not None:
            arguments[arguments.index('-f') + 1] = alternate
        arguments = [self.daemon['process']['executable'], '-t' if testing else '-T'] + arguments
        if not testing:
            peer = self.login['connection']
            hostname = peer['client']
            code, base, error = command(arguments)
            if code:
                fail('The active SSH configuration could not be checked.')
            values = self.settings(base)
            if values.get('usedns') == 'yes':
                try:
                    candidate = socket.gethostbyaddr(hostname)[0]
                    addresses = {str(ipaddress.ip_address(item[4][0])) for item in socket.getaddrinfo(candidate, None)}
                    if hostname in addresses:
                        hostname = candidate
                except (OSError, ValueError):
                    pass
            if any(ch in hostname for ch in ',\r\n\x00'):
                fail('The SSH client hostname cannot be reproduced safely.')
            specification = 'user=%s,addr=%s,host=%s,laddr=%s,lport=%s' % (
                self.login['user'], peer['client'], hostname, peer['server'], peer['server_port'])
            arguments.extend(('-C', specification))
        code, output, error = command(arguments)
        if code:
            fail('The SSH configuration failed validation.')
        return self.settings(output) if not testing else {}

    @staticmethod
    def settings(output):
        result = {}
        for line in text(output).splitlines():
            key, separator, value = line.partition(' ')
            if separator:
                result[key.lower()] = value.strip()
        return result

    def server_version(self):
        code, output, error = command([self.daemon['process']['executable'], '-V'])
        versions = set(re.findall(rb'OpenSSH_[0-9]+\.[0-9]+(?:p[0-9]+)?', output + b'\n' + error))
        if len(versions) != 1:
            fail('The running OpenSSH server version cannot be verified.')
        return versions.pop().decode('ascii')

    def algorithm_supported(self, algorithm, option):
        cache = getattr(self, '_algorithm_support', {})
        marker = (algorithm, option)
        if marker not in cache:
            arguments = [self.daemon['process']['executable'], '-t', '-o', option + '=' + algorithm] + self.daemon['arguments']
            cache[marker] = command(arguments)[0] == 0
            self._algorithm_support = cache
        return cache[marker]

    def key_capabilities(self, settings):
        software = self.server_version()
        option = 'pubkeyacceptedalgorithms' if 'pubkeyacceptedalgorithms' in settings else 'pubkeyacceptedkeytypes'
        policy = settings.get(option, '')
        names = policy.split(',')
        if not policy or len(policy) > 65536 or len(names) > 1024 or any(not re.fullmatch(r'!?[A-Za-z0-9@._*?+-]{1,256}', name) or name[0] in '+-^' for name in names):
            fail('The effective server public-key algorithm policy cannot be verified.')
        minimum = settings.get('requiredrsasize', '1024')
        if not minimum.isdigit() or not 1024 <= int(minimum) <= 16384:
            fail('The effective server RSA key-size policy cannot be verified.')
        fips_path = pathlib.Path('/proc/sys/crypto/fips_enabled')
        fips = False
        if fips_path.exists():
            value = fips_path.read_text().strip()
            if value not in ('0', '1'):
                fail('The server FIPS policy cannot be verified.')
            fips = value == '1'
        minimum = max(int(minimum), 2048 if fips else 1024)
        delay = self.public_offer_delay(settings, software)
        return {'software': software, 'option': option, 'algorithms': names, 'minimum_rsa_bits': minimum, 'fips': fips,
                'public_offer_delay_seconds': delay}

    @staticmethod
    def public_offer_delay(settings, software):
        policy = settings.get('persourcepenalties')
        if policy is None:
            version = re.fullmatch(r'OpenSSH_([0-9]+)\.([0-9]+)(?:p[0-9]+)?', software)
            if not version or tuple(map(int, version.groups())) >= (9, 8):
                fail('The server connection-penalty policy cannot be verified safely.')
            return 0
        if policy == 'no':
            return 0
        fields = {}
        for value in policy.split():
            key, separator, duration = value.partition(':')
            if not separator or key in fields:
                fail('The server connection-penalty policy cannot be verified safely.')
            fields[key] = duration
        seconds = {}
        names = ['authfail', 'noauth', 'grace-exceeded', 'min']
        if 'refuseconnection' in fields:
            names.append('refuseconnection')
        for name in names:
            match = re.fullmatch(r'([0-9]{1,8}(?:\.[0-9]{1,8})?)([smhdw]?)', fields.get(name, ''))
            if not match:
                fail('The server connection-penalty durations cannot be verified safely.')
            seconds[name] = float(match[1]) * {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[match[2]]
        maximum = max(value for name, value in seconds.items() if name != 'min')
        if maximum >= seconds['min'] or maximum > 28:
            fail('This server connection-penalty policy does not allow safe automatic public-key checks.')
        return math.ceil(maximum) + 2 if maximum else 0

    def key_report(self, line, capabilities):
        raw = authentication_blob(line, True)
        if raw is None:
            return None
        size = struct.unpack('>I', raw[:4])[0]
        algorithm = raw[4:4 + size].decode('ascii')
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        report = {'fingerprint': fingerprint, 'algorithm': algorithm, 'status': 'unsupported', 'reason': ''}
        def denied(reason):
            report['reason'] = reason
            return report
        if '-cert-v01@openssh.com' in algorithm:
            report['status'] = 'unknown'
            return denied('Certificate entries require a separate certificate policy and are retained without a direct login claim.')
        if algorithm == 'ssh-dss':
            return denied('DSA is obsolete and is not enabled for new access.')
        if capabilities['fips'] and ('ed25519' in algorithm or algorithm.startswith('ssh-mldsa')):
            return denied('This key type is not permitted in server FIPS mode.')
        if algorithm == 'ssh-rsa':
            try:
                position = 4 + size
                length = struct.unpack('>I', raw[position:position + 4])[0]; position += 4 + length
                length = struct.unpack('>I', raw[position:position + 4])[0]; position += 4
                modulus = raw[position:position + length]
                if len(modulus) != length or not modulus:
                    raise ValueError()
                bits = int.from_bytes(modulus, 'big').bit_length()
            except (ValueError, struct.error):
                return denied('The RSA public key is invalid.')
            if bits < capabilities['minimum_rsa_bits']:
                return denied('The RSA key is smaller than the server minimum of %s bits.' % capabilities['minimum_rsa_bits'])
            signatures = ('rsa-sha2-512', 'rsa-sha2-256')
        else:
            signatures = (algorithm,)
        policy = capabilities['algorithms']
        allowed = [signature for signature in signatures if any(fnmatch.fnmatchcase(signature, name) for name in policy if not name.startswith('!')) and not any(fnmatch.fnmatchcase(signature, name[1:]) for name in policy if name.startswith('!'))]
        if not allowed:
            return denied('The effective server public-key policy does not permit a supported signature for this key.')
        if not any(self.algorithm_supported(signature, capabilities['option']) for signature in allowed):
            return denied('The running OpenSSH server does not support this key signature type.')
        report['status'] = 'allowed'
        report['reason'] = 'Allowed by the effective server algorithm policy; a login or public-key offer test is still required.'
        return report

    def key_paths(self, settings):
        raw = settings.get('authorizedkeysfile', '').split()
        if raw == ['none'] or not raw:
            fail('This server has no manageable AuthorizedKeysFile configuration.')
        if len(raw) > 16:
            fail('This server configures too many authorized key files.')
        paths = []
        for template in raw:
            if template.startswith('~') or '$' in template:
                fail('An authorized key file uses an unsupported expansion.')
            if any(ch in template for ch in '*?['):
                fail('Pattern-based authorized key files are not supported safely.')
            scoped = False
            replacements = {'h': self.home, 'u': self.login['user'], 'U': str(self.uid), '%': '%'}
            def replace(match):
                token = match.group(1)
                if token not in replacements:
                    fail('An authorized key file uses an unsupported expansion token.')
                return replacements[token]
            path = ''
            offset = 0
            while offset < len(template):
                if template[offset] != '%':
                    path += template[offset]
                    offset += 1
                    continue
                if offset + 1 == len(template) or template[offset + 1] not in replacements:
                    fail('An authorized key file uses an unsupported expansion token.')
                scoped |= template[offset + 1] in ('h', 'u', 'U')
                path += replacements[template[offset + 1]]
                offset += 2
            if not path.startswith('/'):
                path = self.home + '/' + path
                scoped = True
            path = safe_path(path)
            if not scoped and os.path.commonpath((self.home, path)) != self.home:
                fail('A shared authorized key file cannot be changed for only this account.')
            if path not in paths:
                paths.append(path)
        return paths

    def writable_probe(self, path):
        if os.path.commonpath((self.home, path)) != self.home:
            directory = parent_fd(path, self.uid)
            if directory is None:
                fail('A configured key folder outside the account home must already exist.')
            os.close(directory)
        existing = read_file(path, self.uid, MAX_CONFIG)
        if existing['exists']:
            parent = parent_fd(path, self.uid)
            target = None
            try:
                target = os.open(os.path.basename(path), os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
                if stamp(os.fstat(target)) != existing['stamp']:
                    fail('A server target changed during its permission check.', 'changed')
                try:
                    code = (2 << 30) | (struct.calcsize('l') << 16) | (ord('f') << 8) | 1
                    flags = struct.unpack('I', fcntl.ioctl(target, code, b'\x00' * 8)[:4])[0]
                    if flags & 0x30:
                        fail('An immutable or append-only server file cannot be changed safely.')
                except OSError as error:
                    if error.errno not in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
                        fail('Server file flags could not be inspected safely.', 'denied')
            except OSError:
                fail('A configured server file is not writable: ' + path, 'denied')
            finally:
                if target is not None:
                    os.close(target)
                os.close(parent)
        elif selinux_enabled() and not shutil.which('matchpathcon'):
            fail('SELinux labeling tools are required to create server key files safely.')
        current = os.path.dirname(path)
        while not os.path.exists(current):
            current = os.path.dirname(current)
        probe = current + '/.nito-probe-' + secrets.token_hex(16)
        fd = parent_fd(probe, self.uid)
        if fd is None:
            fail('A server destination folder is unavailable.', 'denied')
        try:
            target = os.open(os.path.basename(probe), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            os.fsync(target)
            os.close(target)
            os.unlink(os.path.basename(probe), dir_fd=fd)
            os.fsync(fd)
        except OSError:
            fail('A configured server key location is not writable: ' + path, 'denied')
        finally:
            os.close(fd)

    def guard_capability(self):
        if self.guard_launcher:
            return
        try:
            name = pathlib.Path('/proc/1/comm').read_text().strip()
            groups = pathlib.Path('/proc/self/cgroup').read_text()
        except OSError:
            fail('An independent rollback watchdog cannot be arranged on this server.')
        if name == 'systemd':
            if not shutil.which('systemd-run') or not shutil.which('systemctl'):
                fail('This server needs systemd-run for an independent rollback watchdog.')
            code, output, error = command(['systemctl', 'show', '--property=Version'])
            if code:
                fail('The server service manager is unavailable for rollback protection.')
        elif re.search(r'/(?:session-[^/]+\.scope|user@[^/]+\.service)(?:/|$)', groups):
            fail('This server cannot keep rollback protection outside the SSH session.')

    def active_transactions(self):
        if not os.path.exists(self.state_root):
            return
        root = self.state_directory()
        names = os.listdir(root)
        if len(names) > 64:
            fail('Too many unfinished server recovery transactions require review.')
        for name in names:
            if not re.fullmatch(r'[0-9a-f]{64}', name):
                continue
            directory = root + '/' + name
            if os.path.islink(directory):
                fail('The server recovery transaction folder is unsafe.')
            item = read_file(directory + '/state.json', os.geteuid(), MAX_STATE)
            if not item['exists']:
                continue
            try:
                existing = json.loads(item['content'])
            except ValueError:
                fail('A server recovery transaction needs administrator review.')
            if existing.get('login', {}).get('uid') == self.uid and existing.get('phase') not in ('confirmed', 'rolled_back'):
                fail('Another key-management or recovery transaction is still active for this account.', 'changed')

    def publication_lock(self, timeout=15):
        root = self.state_directory()
        fd = os.open(root + '/.publication.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            os.close(fd)
            fail('The server publication lock is unsafe.', 'changed')
        started = time.monotonic()
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if timeout is not None and time.monotonic() - started >= timeout:
                    os.close(fd)
                    fail('Another server update is in progress. Try again after it finishes.', 'changed')
                time.sleep(0.05)

    def inspect(self, public_keys=None):
        lock = self.publication_lock()
        try:
            return self._inspect(public_keys)
        finally:
            os.close(lock)

    def _inspect(self, public_keys=None):
        self.active_transactions()
        self.daemon_check()
        self.guard_capability()
        settings = self.sshd()
        authentication_policy(settings)
        if settings['pubkeyauthentication'] != 'yes':
            fail('Public-key authentication is disabled; this server configuration is unsupported.')
        capabilities = self.key_capabilities(settings)
        if settings['permitemptypasswords'] != 'no':
            fail('This server permits empty-password authentication, so a key-only test cannot be guaranteed.')
        if any(settings.get(key, 'none') != 'none' for key in ('authorizedkeyscommand', 'trustedusercakeys', 'authorizedprincipalscommand')):
            fail('This server uses centrally supplied or certificate-authority SSH access that cannot be fully listed or safely managed here.')
        graph = config_graph(self.daemon['config'], self.uid)
        account_policy(graph)
        directives = [line for source in graph['files'].values() for line in source['content'].splitlines()]
        values = self.daemon['arguments']
        directives += [values[index + 1] for index in range(len(values) - 1) if values[index] == '-o']
        for line in directives:
            parts = config_parts(line)
            if parts and parts[0].lower() == 'authorizedkeysfile' and any(re.search(r'\s', item) for item in parts[1:]):
                fail('Quoted authorized-key paths containing whitespace are unsupported.')
        paths = self.key_paths(settings)
        if any(path in graph['files'] or os.path.commonpath((self.state_root, path)) == self.state_root for path in paths):
            fail('An authorized key path overlaps protected server configuration or recovery files.')
        files = [read_file(path, self.uid) for path in paths]
        if any(re.search(r'-----BEGIN [A-Z ]*PRIVATE KEY-----', item['content']) for item in files):
            fail('An authorized key location contains private key material and will not be displayed.')
        if sum(len(item['content'].encode('utf-8')) for item in files) > MAX_TOTAL:
            fail('The server key files are too large to manage safely.')
        if sum(len(key_lines(item['content'])) for item in files) > 4096:
            fail('The server has too many authorized key entries to manage safely.')
        for path in paths:
            self.writable_probe(path)
        warnings, sources = [], []
        state = {'files': files, 'graph': graph, 'settings': settings, 'daemon': self.daemon, 'capabilities': capabilities}
        snapshot = digest(encoded(state))
        can_disable, reason = self.password_capability(settings)
        can_remove, removal_reason = self.removal_capability()
        if public_keys is None:
            public_keys = []
        if not isinstance(public_keys, list) or len(public_keys) > 4096 or any(not isinstance(key, str) or len(key.encode('utf-8')) > 65536 for key in public_keys):
            fail('The requested public-key compatibility list is invalid.')
        if sum(len(key.encode('utf-8')) for key in public_keys) > MAX_TOTAL:
            fail('The requested public-key compatibility list is too large.')
        reports = {}
        for line in public_keys + [line for item in files for line in key_lines(item['content'])]:
            report = self.key_report(line, capabilities)
            if report:
                reports[report['fingerprint']] = report
        preferred = self.home + '/.ssh/authorized_keys'
        public = {'ok': True, 'user': self.login['user'], 'uid': self.uid, 'gid': self.gid,
                  'home': self.home, 'connection': self.login['connection'], 'boot_id': self.login.get('boot_id', ''),
                  'server_software': capabilities['software'], 'key_capabilities': capabilities, 'key_support': reports,
                  'preferred_path': preferred if preferred in paths else '',
                  'migration_paths': [item['path'] for item in files if item['exists'] and item['path'] != preferred] if preferred in paths else [],
                  'files': [{key: item[key] for key in ('path', 'exists', 'content', 'digest', 'uid', 'gid', 'mode') if key in item} for item in files if item['exists'] or item['path'] == preferred or preferred not in paths],
                  'sources': sources, 'warnings': warnings, 'snapshot': snapshot,
                  'can_disable_password': can_disable, 'password_reason': reason,
                  'can_remove_keys': can_remove, 'remove_keys_reason': removal_reason,
                  'password_disabled': settings.get('passwordauthentication') == 'no'
                      and settings.get('kbdinteractiveauthentication') == 'no'}
        return public, state

    def reload_problem(self):
        try:
            name = pathlib.Path('/proc/1/comm').read_text().strip()
            if name == 'systemd' and owned_listeners(1, self.login['connection']) & owned_listeners(self.daemon['process']['pid'], self.login['connection']):
                return 'Socket-activated SSH reload completion cannot be verified safely on this server.'
            os.kill(self.daemon['process']['pid'], 0)
        except OSError:
            return 'The SSH server cannot be reloaded with the current permissions.'
        return ''

    def password_capability(self, settings):
        authentication_policy(settings)
        problem = self.reload_problem()
        if problem:
            return False, problem
        if settings.get('pubkeyauthentication') != 'yes':
            return False, 'Public-key authentication is disabled in the effective server configuration.'
        methods = settings.get('authenticationmethods', 'any').split()
        if 'any' not in methods and 'publickey' not in methods:
            return False, 'The server requires additional authentication methods that cannot be disabled safely.'
        try:
            self.writable_probe(self.daemon['config'])
            self.password_candidate(settings)
        except (Error, OSError) as error:
            return False, str(error)
        return True, ''

    def without(self, content, setting):
        block = '\nMatch User ' + self.login['user'] + '\n    PasswordAuthentication ' + setting
        at = content.rfind(block)
        rest = content[at + len(block):] if at >= 0 else ''
        if at >= 0 and all(not line.strip() or line.strip()[0] == '#' for line in rest.splitlines()):
            return content[:at] + rest
        return content

    def password_content(self, original):
        original = self.without(original, 'yes\n')
        return original + ('\n' if original and not original.endswith('\n') else '') + '\nMatch User ' + self.login['user'] + '\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n'

    def password_candidate(self, settings):
        original = read_file(self.daemon['config'], self.uid, MAX_CONFIG)
        content = self.password_content(original['content'])
        candidate = self.candidate(original, content)
        if candidate.get('passwordauthentication') != 'no' or candidate.get('kbdinteractiveauthentication') != 'no':
            fail('Earlier Match rules or command-line options prevent safely disabling password login.')
        methods = candidate.get('authenticationmethods', 'any').split()
        if candidate.get('pubkeyauthentication') != 'yes' or ('any' not in methods and 'publickey' not in methods):
            fail('The resulting server policy would not permit a key-only login.')
        return content

    def enable_content(self, original):
        content = self.without(original['content'], 'no\n    KbdInteractiveAuthentication no\n')
        candidate = self.candidate(original, content)
        if candidate.get('passwordauthentication') != 'yes':
            content += ('\n' if content and not content.endswith('\n') else '') + '\nMatch User ' + self.login['user'] + '\n    PasswordAuthentication yes\n'
            candidate = self.candidate(original, content)
        authentication_policy(candidate)
        if candidate.get('passwordauthentication') != 'yes':
            fail('Earlier Match rules or command-line options prevent enabling password login.')
        if not any(method in ('any', 'password') for method in candidate.get('authenticationmethods', 'any').split()):
            fail('The resulting server policy would not permit a password login.')
        if self.uid == 0 and candidate.get('permitrootlogin') != 'yes':
            fail('This server does not allow password login for root (PermitRootLogin).')
        return None if content == original['content'] else content

    def shadow_hash(self):
        with open('/etc/shadow', 'rb') as stream:
            for line in stream.read(MAX_CONFIG).decode('utf-8', 'replace').splitlines():
                fields = line.split(':')
                if len(fields) > 1 and fields[0] == self.login['user']:
                    return fields[1]
        fail('The password of this account is not kept on this server and cannot be set here.')

    def chpasswd(self):
        program = next((trusted_program(path) for path in ('/usr/sbin/chpasswd', '/sbin/chpasswd', '/usr/bin/chpasswd', '/bin/chpasswd') if os.path.exists(path)), None)
        if not program:
            fail('A required server program is unavailable.')
        return program

    def removal_capability(self):
        try:
            self.shadow_hash()
            self.chpasswd()
            if self.enable_content(read_file(self.daemon['config'], self.uid, MAX_CONFIG)) is not None:
                self.writable_probe(self.daemon['config'])
                problem = self.reload_problem()
                if problem:
                    return False, problem
        except Error as error:
            return False, str(error)
        except (OSError, ValueError, KeyError, TypeError):
            return False, 'The active SSH configuration could not be checked.'
        return True, ''

    def set_password(self, value, encrypted=False):
        code, output, error = command([self.chpasswd()] + (['-e'] if encrypted else []), (self.login['user'] + ':' + value + '\n').encode('utf-8'))
        if code:
            fail('The server refused the new password: ' + text(error or output).strip()[:300])

    def candidate(self, original, content):
        directory = os.path.dirname(self.daemon['config'])
        path = directory + '/.nito-check-' + secrets.token_hex(16)
        fd = parent_fd(path, self.uid)
        if fd is None:
            fail('The SSH configuration folder is missing.')
        try:
            target = os.open(os.path.basename(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            for name, value in original['attributes'].items():
                os.setxattr(target, name, base64.b64decode(value, validate=True))
            with os.fdopen(target, 'wb') as stream:
                stream.write(content.encode('utf-8'))
                stream.flush()
                os.fsync(stream.fileno())
            self.sshd(True, path)
            candidate = self.sshd(False, path)
            authentication_policy(candidate)
        finally:
            try:
                os.unlink(os.path.basename(path), dir_fd=fd)
            except FileNotFoundError:
                pass
            os.close(fd)
        return candidate

    def state_directory(self, token=None):
        if token is not None and not re.fullmatch(r'[0-9a-f]{64}', token):
            fail('The server transaction token is invalid.', 'changed')
        root = self.state_root
        fd = parent_fd(root + '/entry', os.geteuid(), True, os.getegid())
        if fd is None:
            fail('The server transaction folder is unavailable.', 'denied')
        os.fchmod(fd, 0o700)
        os.close(fd)
        return root + '/' + token if token else root

    def save_state(self, directory, state):
        data = encoded(state)
        if len(data) > MAX_STATE:
            fail('The server rollback journal is too large.')
        temporary = directory + '/.state-' + secrets.token_hex(12)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, directory + '/state.json')
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        os.fsync(fd)
        os.close(fd)

    def load_state(self, directory):
        item = read_file(directory + '/state.json', os.geteuid(), MAX_STATE)
        if not item['exists']:
            fail('The server transaction expired or is no longer available.', 'expired')
        try:
            state = json.loads(item['content'])
        except ValueError:
            fail('The server rollback journal is invalid.', 'changed')
        if state.get('login') != self.login:
            fail('The server transaction belongs to a different SSH session.', 'changed')
        return state

    def lock_state(self, directory):
        fd = os.open(directory + '/lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            os.close(fd)
            fail('The server transaction lock is unsafe.', 'changed')
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def start_guard(self, directory):
        source = source_code()
        path = directory + '/guard.py'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(source)
            stream.flush()
            os.fsync(stream.fileno())
        if self.guard_launcher:
            self.guard_launcher(directory)
        elif pathlib.Path('/proc/1/comm').read_text().strip() == 'systemd':
            unit = 'nito-keyguard-' + os.path.basename(directory)
            code, output, error = command(['systemd-run', '--quiet', '--unit=' + unit,
                '--property=Type=simple', trusted_program(sys.executable), '-I', path, '--watchdog', directory])
            if code:
                fail('The independent rollback watchdog could not be started.')
        else:
            subprocess.Popen([trusted_program(sys.executable), '-I', path, '--watchdog', directory], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        started = time.monotonic()
        while time.monotonic() - started < 5:
            if os.path.isfile(directory + '/ready'):
                return
            time.sleep(0.02)
        fail('The rollback watchdog did not become ready.')

    def verify_graph(self, state):
        self.daemon_check()
        current = config_graph(self.daemon['config'], self.uid)
        expected = state['graph']
        if current['patterns'] != expected['patterns'] or set(current['files']) != set(expected['files']):
            fail('The server SSH configuration include graph changed. Start again.', 'changed')
        for path, item in current['files'].items():
            reference = state['files'].get(path, {}).get('expected', expected['files'][path])
            if not same_file(reference, item):
                fail('The server SSH configuration changed. Start again.', 'changed')

    def publish(self, directory, state, path, content):
        entry = state['files'][path]
        before = entry['expected']
        current = read_file(path, self.uid, MAX_CONFIG)
        if not same_file(before, current):
            fail('A server file changed outside this wizard. It was not overwritten.', 'changed')
        inside = os.path.commonpath((self.home, path)) == self.home
        fd = parent_fd(path, self.uid, inside, self.gid, state['created'])
        if fd is None:
            fail('A server destination is unavailable.', 'denied')
        temporary = '.nito-key-' + secrets.token_hex(16)
        target = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
        try:
            data = content.encode('utf-8')
            offset = 0
            while offset < len(data):
                written = os.write(target, data[offset:])
                if written <= 0:
                    fail('A server file could not be written.', 'denied')
                offset += written
            original = entry['before']
            uid = original.get('uid', self.uid if inside else os.geteuid())
            gid = original.get('gid', self.gid if inside else os.getegid())
            mode = original.get('mode', 0o600 if inside else 0o644)
            os.fchown(target, uid, gid)
            os.fchmod(target, mode)
            values = original['attributes']
            if not original['exists']:
                label_created(target, path)
            for name, value in values.items():
                os.setxattr(target, name, base64.b64decode(value, validate=True))
            os.fsync(target)
            prepared = {'path': path, 'exists': True, 'content': content, 'digest': digest(data),
                        'stamp': stamp(os.fstat(target)), 'attributes': attributes(target),
                        'uid': uid, 'gid': gid, 'mode': mode}
            state['pending'] = {'path': path, 'after': prepared, 'temporary': temporary}
            self.save_state(directory, state)
            named = os.stat(os.path.dirname(path), follow_symlinks=False)
            if (named.st_dev, named.st_ino) != (os.fstat(fd).st_dev, os.fstat(fd).st_ino):
                fail('A server destination folder changed.', 'changed')
            if not same_file(before, read_file(path, self.uid, MAX_CONFIG)):
                fail('A server file changed before publication.', 'changed')
            if before['exists']:
                os.replace(temporary, os.path.basename(path), src_dir_fd=fd, dst_dir_fd=fd)
            else:
                os.link(temporary, os.path.basename(path), src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                os.unlink(temporary, dir_fd=fd)
            os.fsync(fd)
            published = read_file(path, self.uid, MAX_CONFIG)
            if not same_file(prepared, published, True):
                fail('A published server file failed its read-back integrity check.', 'changed')
            entry['expected'] = published
            state.pop('pending', None)
            self.save_state(directory, state)
        finally:
            os.close(target)
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass
            os.close(fd)

    def remove(self, directory, state, path):
        entry = state['files'][path]
        before = read_file(path, self.uid, MAX_CONFIG)
        if not same_file(entry['expected'], before):
            fail('A server file changed before deletion.', 'changed')
        if not before['exists']:
            return
        entry['deletion_pending'] = True
        self.save_state(directory, state)
        fd = parent_fd(path, self.uid)
        if fd is None:
            fail('A server deletion folder is missing.', 'changed')
        try:
            if not same_file(before, read_file(path, self.uid, MAX_CONFIG)):
                fail('A server file changed before deletion.', 'changed')
            try:
                os.unlink(os.path.basename(path), dir_fd=fd)
            except FileNotFoundError:
                entry.pop('deletion_pending', None)
                self.save_state(directory, state)
                fail('A server file was removed by another administrator.', 'changed')
            os.fsync(fd)
            absent = read_file(path, self.uid, MAX_CONFIG)
            if absent['exists']:
                fail('A server file was recreated during deletion.', 'changed')
            entry['expected'] = absent
            entry.pop('deletion_pending', None)
            self.save_state(directory, state)
        finally:
            os.close(fd)

    def reload(self):
        self.daemon_check()
        self.sshd(True)
        pid = self.daemon['process']['pid']
        previous = owned_listeners(pid, self.login['connection'])
        if not previous:
            fail('The active SSH listener cannot be verified before reload.')
        os.kill(pid, signal.SIGHUP)
        started = time.monotonic()
        while time.monotonic() - started < 10:
            self.daemon_check()
            current = owned_listeners(pid, self.login['connection'])
            if current and not current & previous:
                return
            time.sleep(0.05)
        fail('The SSH listener did not confirm a completed reload.', 'timeout')

    def stage(self, request):
        lock = self.publication_lock()
        try:
            return self._stage(request)
        finally:
            os.close(lock)

    def _stage(self, request):
        public, inspection = self._inspect()
        if request.get('snapshot') != public['snapshot']:
            fail('The server changed after inspection. Start again.', 'changed')
        password_login = request.get('password_login') is True
        changes = request.get('changes')
        if password_login:
            if not public['can_remove_keys']:
                fail(public['remove_keys_reason'])
            changes = [{'path': item['path'], 'content': ''.join(line + '\n' for line in key_lines(item['content']) if authentication_blob(line, True) is None)}
                       for item in inspection['files'] if any(authentication_blob(line, True) is not None for line in key_lines(item['content']))]
        if not isinstance(changes, list) or len(changes) > 16:
            fail('The requested server key changes are invalid.')
        available = {item['path']: item for item in inspection['files']}
        deleted = [item for item in changes if isinstance(item, dict) and item.get('delete') is True]
        carried = []
        for item in deleted:
            path = item.get('path')
            lines = key_lines(available.get(path, {}).get('content', ''))
            removed = item.get('remove_lines', [])
            if path not in public['migration_paths'] or 'content' in item or not isinstance(removed, list) or any(type(i) is not int or not 0 <= i < len(lines) or authentication_blob(lines[i], True) is None for i in removed) or len(set(removed)) != len(removed):
                fail('Only configured account key files can be migrated with explicit key removals.')
            carried.extend(line for i, line in enumerate(lines) if i not in removed)
        if deleted:
            target = next((item for item in changes if isinstance(item, dict) and item.get('path') == public['preferred_path']), {})
            if target.get('delete') is True or not isinstance(target.get('content'), str) or Counter(carried) - Counter(key_lines(target['content'])):
                fail('The preferred key file must preserve every retained source line.')
        records = {}
        for change in changes:
            if not isinstance(change, dict) or change.get('path') not in available or change['path'] in records:
                fail('A requested key file is not part of the effective server configuration.')
            original = available[change['path']]
            deleting = change.get('delete') is True
            desired = '' if deleting else change.get('content')
            staged = original['content'] if deleting else key_plan(original['content'], desired, carried if change['path'] == public['preferred_path'] else ())
            records[change['path']] = {'before': original, 'expected': original, 'desired': desired,
                                       'staged': staged, 'kind': 'keys', 'delete': deleting}
        for path, original in available.items():
            if path not in records:
                records[path] = {'before': original, 'expected': original, 'desired': original['content'], 'staged': original['content'], 'kind': 'watch'}
        add_only = request.get('add_only') is True
        if add_only:
            for item in records.values():
                if item['kind'] != 'keys':
                    continue
                if item.get('delete'):
                    fail('Without the login test keys can only be added.')
                item['desired'] = item['staged']
        test_key = request.get('test_key')
        if password_login:
            test_key = None
        elif not isinstance(test_key, str) or len(test_key.splitlines()) != 1 or not public_key(test_key):
            fail('Select a normal Vault SSH key to test before applying server changes.')
        selected = authentication_blob(test_key) if test_key else None
        capabilities = inspection['capabilities']
        chosen_report = self.key_report(test_key, capabilities) if test_key else None
        if test_key and (not chosen_report or chosen_report['status'] != 'allowed'):
            fail('The selected test key is not supported by the effective server policy.')
        existing = {authentication_blob(line) for item in available.values() for line in key_lines(item['content'])}
        for item in records.values():
            if item['kind'] != 'keys' or item.get('delete'):
                continue
            for line in key_lines(item['desired']):
                if public_key(line) and authentication_blob(line) not in existing:
                    report = self.key_report(line, capabilities)
                    if not report or report['status'] != 'allowed':
                        fail('A new SSH key is not supported by the running server: ' + (report['reason'] if report else 'invalid public key'))
        desired_files = {path: item['content'] for path, item in available.items()}
        desired_files.update({path: item['desired'] for path, item in records.items()})
        if sum(len(value.encode('utf-8')) for value in desired_files.values()) > MAX_TOTAL:
            fail('The requested server key files are too large.')
        if sum(len(key_lines(value)) for value in desired_files.values()) > 4096:
            fail('The requested server key files contain too many entries.')
        if not password_login and (selected is None or not any(authentication_blob(line) == selected
                                       for value in desired_files.values() for line in key_lines(value))):
            fail('The selected test key must remain installed as a normal authentication key.')
        root = self.state_directory()
        if len(os.listdir(root)) > 64:
            fail('Too many unfinished server management transactions require review.')
        token = secrets.token_hex(32)
        directory = root + '/' + token
        os.mkdir(directory, 0o700)
        state = {'version': 1, 'login': self.login, 'daemon': self.daemon, 'graph': inspection['graph'],
                 'files': records, 'phase': 'staging', 'deadline': time.monotonic() + LEASE,
                 'created': [], 'password_changed': False, 'add_only': add_only,
                 'untested': add_only or request.get('untested') is True, 'password_login': password_login}
        self.save_state(directory, state)
        lock = self.lock_state(directory)
        try:
            self.start_guard(directory)
            for path, entry in records.items():
                if entry['staged'] != entry['before']['content']:
                    self.publish(directory, state, path, entry['staged'])
            state['phase'] = 'staged'
            self.save_state(directory, state)
        except Exception:
            conflicts = self.rollback_state(directory, state)
            if conflicts:
                fail('Rollback found concurrent changes. Administrator recovery files are in ' + directory, 'changed')
            if not conflicts and not os.path.exists(directory + '/ready'):
                shutil.rmtree(directory)
            raise
        finally:
            os.close(lock)
        return {'ok': True, 'transaction': token, 'expires_in': LEASE}

    def rollback_state(self, directory, state):
        if state['phase'] == 'rolled_back':
            return []
        if state['phase'] == 'confirmed':
            fail('The server changes have already been confirmed.', 'changed')
        conflicts = []
        pending = state.get('pending')
        if pending:
            path = pending['path']
            try:
                parent = parent_fd(path, self.uid)
                if parent is None:
                    fail('A rollback destination folder is missing.', 'changed')
                try:
                    try:
                        temporary = os.stat(pending['temporary'], dir_fd=parent, follow_symlinks=False)
                        if [temporary.st_dev, temporary.st_ino] == pending['after']['stamp'][:2]:
                            os.unlink(pending['temporary'], dir_fd=parent)
                    except FileNotFoundError:
                        pass
                finally:
                    os.close(parent)
                current = read_file(path, self.uid, MAX_CONFIG)
                if same_file(pending['after'], current, True):
                    state['files'][path]['expected'] = current
                elif not same_file(state['files'][path]['expected'], current):
                    conflicts.append(path)
                state.pop('pending', None)
            except (OSError, Error):
                conflicts.append(path)

        def restore(path, entry):
            try:
                current = read_file(path, self.uid, MAX_CONFIG)
                if entry.get('restored') and same_file(entry['expected'], current):
                    return True
                if same_file(entry['before'], current):
                    entry['restored'] = True
                    return True
                if entry.get('deletion_pending') and not current['exists']:
                    entry['expected'] = current
                    entry.pop('deletion_pending', None)
                if not same_file(entry['expected'], current):
                    conflicts.append(path)
                    return False
                if entry['before']['exists']:
                    self.publish(directory, state, path, entry['before']['content'])
                else:
                    fd = parent_fd(path, self.uid)
                    if fd is None:
                        conflicts.append(path)
                        return False
                    try:
                        if not same_file(current, read_file(path, self.uid, MAX_CONFIG)):
                            conflicts.append(path)
                            return False
                        os.unlink(os.path.basename(path), dir_fd=fd)
                        os.fsync(fd)
                        absent = read_file(path, self.uid, MAX_CONFIG)
                        if absent['exists']:
                            conflicts.append(path)
                            return False
                        entry['expected'] = absent
                    finally:
                        os.close(fd)
                entry['restored'] = True
                self.save_state(directory, state)
                return True
            except (OSError, Error):
                conflicts.append(path)
                return False

        safe = True
        for path, entry in state['files'].items():
            if entry['kind'] == 'watch':
                try:
                    if same_file(entry['expected'], read_file(path, self.uid, MAX_CONFIG)):
                        continue
                except (OSError, Error):
                    pass
                conflicts.append(path)
                safe = False
        for path, entry in state['files'].items():
            if entry['kind'] == 'config':
                safe = restore(path, entry) and safe and path not in conflicts
        if safe and (state.get('reload_pending') or state.get('password_reloaded')):
            try:
                self.reload()
                state['reload_pending'] = False
                state['password_reloaded'] = False
                self.save_state(directory, state)
            except (OSError, Error):
                conflicts.append(self.daemon['config'])
                safe = False
        for path, entry in state['files'].items():
            if entry.get('delete'):
                safe = restore(path, entry) and safe and path not in conflicts
        if safe or state.get('password_login'):
            for path, entry in reversed(list(state['files'].items())):
                if entry['kind'] == 'keys' and not entry.get('delete'):
                    restore(path, entry)
        else:
            state['keys_retained_for_access'] = True
        for path in reversed(state['created']):
            try:
                os.rmdir(path)
            except OSError:
                pass
        if state.get('password_set') and not state.get('password_restored'):
            try:
                current = self.shadow_hash()
                if safe and current != state['password_hash'] and state.get('password_new') != current:
                    conflicts.append('/etc/shadow')
                elif safe:
                    if current != state['password_hash']:
                        self.set_password(state['password_hash'], True)
                    state['password_restored'] = True
                    self.save_state(directory, state)
                else:
                    conflicts.append('/etc/shadow')
            except (OSError, Error):
                conflicts.append('/etc/shadow')
        state['phase'] = 'rollback_conflict' if conflicts else 'rolled_back'
        state['conflicts'] = sorted(set(conflicts))
        self.save_state(directory, state)
        return conflicts

    def transaction(self, request):
        lock = self.publication_lock()
        try:
            return self._transaction(request)
        finally:
            os.close(lock)

    def _transaction(self, request):
        token = request.get('transaction')
        if not isinstance(token, str):
            fail('A server transaction token is required.', 'changed')
        directory = self.state_directory(token)
        if not os.path.isdir(directory) or os.path.islink(directory):
            fail('The server transaction is no longer available.', 'expired')
        lock = self.lock_state(directory)
        try:
            state = self.load_state(directory)
            self.daemon = state['daemon']
            operation = request['op']
            if operation == 'rollback':
                conflicts = self.rollback_state(directory, state)
                if conflicts:
                    fail('Automatic rollback found concurrent changes. Recovery files are in ' + directory, 'changed')
                return {'ok': True, 'rolled_back': True}
            if state['phase'] not in ('staged', 'committed', 'password_disabled', 'password_enabled'):
                fail('The server transaction is no longer active.', 'expired')
            if state['deadline'] <= time.monotonic():
                self.rollback_state(directory, state)
                fail('The server transaction expired and rollback was attempted.', 'expired')
            self.verify_graph(state)
            for path, entry in state['files'].items():
                if not same_file(entry['expected'], read_file(path, self.uid, MAX_CONFIG)):
                    fail('A server file changed outside this wizard. It was not overwritten.', 'changed')
            if operation == 'renew':
                state['deadline'] = time.monotonic() + LEASE
            elif operation == 'commit':
                if state['phase'] != ('password_enabled' if state.get('password_login') else 'staged'):
                    fail('The staged server key changes have already been applied.', 'changed')
                for path, entry in sorted(state['files'].items(), key=lambda value: bool(value[1].get('delete'))):
                    if entry.get('delete'):
                        self.remove(directory, state, path)
                    elif entry['kind'] != 'watch' and entry['expected']['content'] != entry['desired']:
                        self.publish(directory, state, path, entry['desired'])
                self.verify_graph(state)
                state['phase'] = 'committed'
            elif operation == 'disable_password':
                if state.get('add_only') or state.get('untested') or state.get('password_login'):
                    fail('Without the login test password login cannot be disabled.')
                if state['phase'] != 'committed':
                    fail('A successful key test and committed key changes are required first.', 'changed')
                settings = self.sshd()
                possible, reason = self.password_capability(settings)
                if not possible:
                    fail(reason)
                path = self.daemon['config']
                original = read_file(path, self.uid, MAX_CONFIG)
                desired = self.password_candidate(settings)
                self.verify_graph(state)
                state['files'][path] = {'before': original, 'expected': original, 'desired': desired,
                                        'staged': desired, 'kind': 'config'}
                state['password_changed'] = True
                self.save_state(directory, state)
                try:
                    self.publish(directory, state, path, desired)
                    self.sshd(True)
                    effective = self.sshd()
                    authentication_policy(effective)
                    if effective.get('passwordauthentication') != 'no' or effective.get('kbdinteractiveauthentication') != 'no':
                        fail('The effective SSH password policy did not change as expected.')
                    self.verify_graph(state)
                    state['reload_pending'] = True
                    self.save_state(directory, state)
                    self.reload()
                    effective = self.sshd()
                    authentication_policy(effective)
                    if effective.get('passwordauthentication') != 'no' or effective.get('kbdinteractiveauthentication') != 'no':
                        fail('The reloaded SSH password policy could not be verified.')
                    self.verify_graph(state)
                    state['password_reloaded'] = True
                    state['reload_pending'] = False
                    self.save_state(directory, state)
                except Exception:
                    conflicts = self.rollback_state(directory, state)
                    if conflicts:
                        fail('Rollback needs administrator review. Recovery files are in ' + directory, 'changed')
                    raise
                state['phase'] = 'password_disabled'
            elif operation == 'enable_password':
                password = request.get('password')
                if not isinstance(password, str) or not 0 < len(password) <= 1024 or any(ch in password for ch in '\r\n\x00'):
                    fail('The new password is invalid.')
                if not state.get('password_login') or state['phase'] != 'staged':
                    fail('The server transaction is no longer active.', 'changed')
                path = self.daemon['config']
                original = read_file(path, self.uid, MAX_CONFIG)
                desired = self.enable_content(original)
                if desired is not None and self.reload_problem():
                    fail(self.reload_problem())
                state['password_hash'] = self.shadow_hash()
                if desired is not None:
                    state['files'][path] = {'before': original, 'expected': original, 'desired': desired, 'staged': desired, 'kind': 'config'}
                    state['password_changed'] = True
                state['password_set'] = True
                self.save_state(directory, state)
                try:
                    self.set_password(password)
                    state['password_new'] = self.shadow_hash()
                    self.save_state(directory, state)
                    if state['password_new'] == state['password_hash']:
                        fail('The effective SSH password policy did not change as expected.')
                    if desired is not None:
                        self.verify_graph(state)
                        self.publish(directory, state, path, desired)
                        self.sshd(True)
                        state['reload_pending'] = True
                        self.save_state(directory, state)
                        self.reload()
                        state['password_reloaded'] = True
                        state['reload_pending'] = False
                        self.save_state(directory, state)
                    effective = self.sshd()
                    authentication_policy(effective)
                    if effective.get('passwordauthentication') != 'yes':
                        fail('The effective SSH password policy did not change as expected.')
                except Exception:
                    conflicts = self.rollback_state(directory, state)
                    if conflicts:
                        fail('Rollback needs administrator review. Recovery files are in ' + directory, 'changed')
                    raise
                password = None
                state['phase'] = 'password_enabled'
            elif operation == 'confirm':
                if state['phase'] not in ('committed', 'password_disabled'):
                    fail('Final connection verification is required before confirmation.', 'changed')
                state['phase'] = 'confirmed'
            else:
                fail('The server management operation is unsupported.')
            self.save_state(directory, state)
            return {'ok': True, 'transaction': token, 'phase': state['phase'], 'expires_in': LEASE}
        except Exception:
            if request.get('op') in ('commit', 'disable_password', 'enable_password') and 'state' in locals() and state.get('phase') not in ('confirmed', 'rolled_back', 'rollback_conflict'):
                conflicts = self.rollback_state(directory, state)
                if conflicts:
                    fail('Rollback needs administrator review. Recovery files are in ' + directory, 'changed')
            raise
        finally:
            os.close(lock)

def watchdog(directory):
    os.umask(0o077)
    initial = json.loads(pathlib.Path(directory + '/state.json').read_text())
    runtime = Runtime(initial['login'], initial['daemon'], os.path.dirname(directory))
    fd = os.open(directory + '/ready', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.fsync(fd)
    os.close(fd)
    while True:
        publication = runtime.publication_lock(None)
        lock = runtime.lock_state(directory)
        try:
            state = runtime.load_state(directory)
            if state['phase'] in ('confirmed', 'rolled_back'):
                cleanup = True
                break
            if state['phase'] == 'rollback_conflict':
                cleanup = False
                break
            boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            if state['deadline'] <= time.monotonic() or state['login'].get('boot_id', boot) != boot:
                cleanup = not runtime.rollback_state(directory, state)
                break
        finally:
            os.close(lock)
            os.close(publication)
        time.sleep(1)
    if cleanup:
        shutil.rmtree(directory)

def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ['LC_ALL'] = 'C'
    os.environ['LANG'] = 'C'
    if len(sys.argv) == 3 and sys.argv[1] == '--watchdog':
        watchdog(safe_path(sys.argv[2]))
        return
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            fail('The server management request is too large.')
        request = json.loads(raw)
        if not isinstance(request, dict) or not isinstance(request.get('op'), str):
            fail('The server management request is invalid.')
        login = context()
        if os.geteuid() != 0:
            response = elevate(request, login)
        else:
            request.pop('sudoPassword', None)
            runtime = Runtime(login)
            operation = request['op']
            if operation == 'inspect':
                response, unused = runtime.inspect(request.get('public_keys'))
            elif operation == 'stage':
                response = runtime.stage(request)
            else:
                response = runtime.transaction(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code}
    except (OSError, ValueError, KeyError, TypeError):
        response = {'ok': False, 'error': 'The server operation could not be completed safely.', 'code': 'denied'}
    output = encoded(response)
    if len(output) > MAX_REQUEST:
        output = encoded({'ok': False, 'error': 'The server response is too large.', 'code': 'unsupported'})
    sys.stdout.buffer.write(output + b'\n')
    sys.stdout.buffer.flush()

if __name__ == '__main__':
    main()
