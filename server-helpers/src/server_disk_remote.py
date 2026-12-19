import errno
import fcntl
import hashlib
import json
import os
import pwd
import re
import resource
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time

MAX_REQUEST = 2 * 1024 * 1024
MAX_DEVICES = 1024
MAX_TABLE = 256 * 1024
PROGRAM_DIRECTORIES = ('/usr/sbin', '/sbin', '/usr/bin', '/bin')
COLUMNS = 'KNAME,NAME,PKNAME,TYPE,SIZE,FSTYPE,LABEL,UUID,RO,RM,ROTA,MODEL,SERIAL,TRAN'
TYPES = ('disk', 'part', 'lvm', 'crypt', 'mpath', 'md', 'raid0', 'raid1', 'raid4', 'raid5', 'raid6', 'raid10')
SKIPPED = re.compile(r'(loop|ram|zram|sr|fd|nbd)[0-9]')
KERNEL_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:+-]{0,63}')
MAPPER_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}')
IDENTIFIER = re.compile(r'[A-Za-z0-9-]{4,64}')
LABEL = re.compile(r'[A-Za-z0-9_.-]{0,12}')
MOUNT_POINT = re.compile(r'/[A-Za-z0-9._/-]{1,254}')
SYSTEMS = {
    'ext4': {'make': ('mkfs.ext4', '-F', '-q', '-E', 'nodiscard'), 'label': '-L', 'pass': '2'},
    'xfs': {'make': ('mkfs.xfs', '-f', '-q', '-K'), 'label': '-L', 'pass': '0'},
    'btrfs': {'make': ('mkfs.btrfs', '-f', '-q', '-K'), 'label': '-L', 'pass': '0'},
}
GROW = {'ext2': 'resize2fs', 'ext3': 'resize2fs', 'ext4': 'resize2fs', 'xfs': 'xfs_growfs', 'btrfs': 'btrfs'}
CHECK = {'ext2': ('e2fsck', '-n', '-f'), 'ext3': ('e2fsck', '-n', '-f'), 'ext4': ('e2fsck', '-n', '-f'),
         'xfs': ('xfs_repair', '-n'), 'btrfs': ('btrfs', 'check', '--readonly')}
MOUNTABLE = ('ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'vfat', 'exfat', 'ntfs', 'f2fs', 'jfs', 'reiserfs', 'udf', 'iso9660')
SYSTEM_PATHS = ('/', '/boot', '/boot/efi', '/boot/firmware', '/efi', '/usr', '/etc', '/var', '/var/lib', '/var/log', '/root', '/bin', '/sbin',
                '/lib', '/lib64', '/nix', '/snap')
RESERVED = ('/', '/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/root', '/run', '/sbin', '/sys', '/tmp', '/usr', '/var')
VIRTUAL = ('/dev', '/proc', '/run', '/sys')
SECTOR = 512
MINIMUM_GROWTH = 8 * 1024 * 1024
STEP_SECONDS = 55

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
    kept, total, lock = {1: [], 2: []}, [0], threading.Lock()

    def stop():
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass

    def drain(stream, key):
        try:
            while True:
                block = stream.read1(65536)
                if not block:
                    return
                with lock:
                    total[0] += len(block)
                    over = total[0] > MAX_REQUEST
                    if not over:
                        kept[key].append(block)
                if over:
                    stop()
        except (OSError, ValueError):
            return
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def feed():
        try:
            if data:
                process.stdin.write(data)
            process.stdin.close()
        except OSError:
            pass

    workers = [threading.Thread(target=drain, args=(process.stdout, 1), daemon=True),
               threading.Thread(target=drain, args=(process.stderr, 2), daemon=True), threading.Thread(target=feed, daemon=True)]
    for worker in workers:
        worker.start()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        stop()
        process.wait()
        for worker in workers:
            worker.join(5)
        fail('A server command timed out.', 'timeout')
    for worker in workers:
        worker.join(5)
    if total[0] > MAX_REQUEST:
        fail('A server command returned too much data.')
    return process.returncode, b''.join(kept[1]), b''.join(kept[2])

def printable(data, limit=600):
    value = data.decode('utf-8', 'replace') if isinstance(data, bytes) else str(data)
    return ''.join(ch if ch == '\n' or (ch.isprintable() and ch != '�') else ' ' for ch in value).strip()[-limit:]

def source_code():
    source = globals().get('__nito_source__')
    if not isinstance(source, str):
        with open(__file__, encoding='utf-8') as handle:
            source = handle.read()
    if len(source.encode('utf-8')) > 96 * 1024 - 8192:
        fail('The remote management helper is too large.')
    return source

def context():
    supplied = globals().get('__nito_context__')
    if supplied is not None:
        return supplied
    account = pwd.getpwuid(os.getuid())
    return {'uid': account.pw_uid, 'user': account.pw_name, 'home': account.pw_dir}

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
    wrapper = ('import os,sys;os.geteuid()==0 or sys.exit(127);sys.stdout.buffer.write(' + repr(marker)
               + ');sys.stdout.buffer.flush();__nito_source__=' + repr(source_code()) + ';__nito_context__='
               + repr(login) + ';exec(compile(__nito_source__,"<nito-server-disks>","exec"))')
    if len(wrapper.encode('utf-8')) > 122880:
        fail('The privileged helper argument is too large.')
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

def lsblk_value(value):
    return re.sub(r'\\x([0-9A-Fa-f]{2})', lambda match: chr(int(match.group(1), 16)), value)

def octal(value):
    return re.sub(r'\\([0-7]{3})', lambda match: chr(int(match.group(1), 8)), value)

def fstab_field(value):
    return ''.join('\\%03o' % ord(ch) if ch in ' \t\n\\' else ch for ch in value)

class Disks:
    def __init__(self, login, root='/', programs=PROGRAM_DIRECTORIES, run=command, trusted=trusted_program, space=os.statvfs, owner=0,
                 unused=None):
        self.login, self.root, self.programs, self.run, self.trusted, self.space, self.owner = login, root, programs, run, trusted, space, owner
        self.unused = unused or self.exclusive
        self.deadline = time.monotonic() + 62
        home = login.get('home') if isinstance(login, dict) else None
        self.important = set(SYSTEM_PATHS)
        if isinstance(home, str) and home.startswith('/') and os.path.normpath(home) == home:
            self.important.add(home)

    def path(self, value):
        return os.path.join(self.root, value.lstrip('/'))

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

    def read(self, name, limit=MAX_TABLE, required=False, absent=False):
        try:
            with open(self.path(name), 'rb') as handle:
                data = handle.read(limit + 1)
        except OSError as error:
            if required and not (absent and error.errno == errno.ENOENT):
                fail('A required server program does not work on this server.', 'unsupported', name)
            return ''
        if len(data) > limit:
            fail('The server response is too large.')
        return data.decode('utf-8', 'replace')

    @staticmethod
    def exclusive(path):
        try:
            os.close(os.open(path, os.O_RDONLY | os.O_EXCL | os.O_CLOEXEC))
            return True
        except OSError:
            return False

    def number(self, name):
        text = self.read(name).strip()
        return int(text) if text.isdigit() and len(text) < 20 else 0

    def kernel(self, source):
        if not source.startswith('/dev/'):
            return ''
        real, base = os.path.realpath(self.path(source)), os.path.realpath(self.path('/dev'))
        return os.path.basename(real) if os.path.dirname(real) == base else ''

    def step(self, arguments, seconds=STEP_SECONDS):
        left = self.deadline - time.monotonic()
        if left < 2:
            fail('A server command timed out.', 'timeout')
        code, output, error = self.run(arguments, None, max(2, min(seconds, left)))
        if code != 0:
            fail('The server did not accept the change.', 'refused', printable(error or output))
        return output

    def listing(self):
        command = [self.program('lsblk'), '-P', '-b', '-o']
        code, output, error = self.run(command + [COLUMNS + ',PARTUUID'], None, 20)
        if code != 0:
            code, output, error = self.run(command + [COLUMNS], None, 20)
        if code != 0:
            fail('A required server program does not work on this server.', 'unsupported', 'lsblk')
        devices = {}
        for line in output.decode('utf-8', 'replace').split('\n'):
            row = {key: lsblk_value(value) for key, value in re.findall(r'([A-Z][A-Z0-9_:-]*)="((?:[^"\\]|\\.)*)"', line)}
            name = row.get('KNAME', '')
            if name in devices or not KERNEL_NAME.fullmatch(name) or row.get('TYPE') not in TYPES or SKIPPED.match(name):
                continue
            size = row.get('SIZE', '')
            devices[name] = {
                'name': name, 'title': printable(row.get('NAME', name), 128) or name, 'parent': row.get('PKNAME', ''), 'type': row['TYPE'],
                'size': int(size) if size.isdigit() and len(size) < 20 else 0, 'fs': printable(row.get('FSTYPE', ''), 32),
                'label': printable(row.get('LABEL', ''), 128), 'uuid': printable(row.get('UUID', ''), 64), 'ro': row.get('RO') == '1',
                'removable': row.get('RM') == '1', 'rotational': row.get('ROTA') == '1', 'model': printable(row.get('MODEL', ''), 100),
                'serial': printable(row.get('SERIAL', ''), 100), 'transport': printable(row.get('TRAN', ''), 16),
                'partuuid': row.get('PARTUUID', ''), 'mounts': [], 'options': '', 'swap': False, 'table': [], 'children': set(), 'uncertain': False, 'mounted_as': None}
            if len(devices) > MAX_DEVICES:
                fail('The server response is too large.')
        self.probe(devices)
        for name, device in devices.items():
            if device['parent'] not in devices or device['parent'] == name:
                device['parent'] = ''
            else:
                devices[device['parent']]['children'].add(name)
        for name, device in devices.items():
            try:
                holders = os.listdir(self.path('/sys/class/block/' + name + '/holders'))
            except OSError:
                holders, device['uncertain'] = [], True
            device['children'].update(holder for holder in holders if holder in devices and holder != name)
            device['kernel'] = self.kernel_identity(name, device['parent'])
        return devices

    def kernel_identity(self, name, parent):
        block = '/sys/class/block/'
        sequence = self.number(block + name + '/diskseq') or (self.number(block + parent + '/diskseq') if parent else 0)
        wwid = ''
        for source in (name + '/wwid', name + '/device/wwid') + ((parent + '/wwid', parent + '/device/wwid') if parent else ()):
            wwid = wwid or printable(self.read(block + source), 200)
        return [self.read(block + name + '/dev').strip(), self.number(block + name + '/start'), self.number(block + name + '/size'), sequence, wwid]

    def unchanged(self, device):
        if self.kernel_identity(device['name'], device['parent']) != device['kernel'] or not device['kernel'][0]:
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')

    def probe(self, devices):
        blkid = self.find('blkid')
        if os.path.isdir(self.path('/run/udev/data')) or not blkid:
            return
        try:
            code, output, error = self.run([blkid, '-c', '/dev/null'], None, 20)
            if code != 0 or not output:
                code, output, error = self.run([blkid], None, 20)
        except Error:
            return
        for line in output.decode('utf-8', 'replace').split('\n'):
            path, _, rest = line.partition(': ')
            name = self.kernel(path)
            if name in devices:
                found = dict(re.findall(r'\b([A-Z_]+)="((?:[^"\\]|\\.)*)"', rest))
                device = devices[name]
                device['fs'] = device['fs'] or printable(found.get('TYPE', ''), 32)
                device['label'] = device['label'] or printable(found.get('LABEL', ''), 128)
                device['partuuid'] = device['partuuid'] or found.get('PARTUUID', '')
                device['uuid'] = device['uuid'] or printable(found.get('UUID', ''), 64)

    def mounts(self, devices):
        numbers = {self.read('/sys/class/block/' + name + '/dev').strip(): name for name in devices}
        numbers.pop('', None)
        mounted = set()
        listed = self.read('/proc/self/mountinfo', 8 * 1024 * 1024, required=True)
        if ' - ' not in listed:
            fail('A required server program does not work on this server.', 'unsupported', '/proc/self/mountinfo')
        for line in listed.split('\n'):
            parts = line.split(' ')
            if '-' not in parts or len(parts) < 10 or parts.index('-') + 2 >= len(parts):
                continue
            point, source = octal(parts[4]), octal(parts[parts.index('-') + 2])
            mounted.add(point)
            name = self.kernel(source)
            if name not in devices:
                name = numbers.get(parts[2], '')
            if name in devices and point not in devices[name]['mounts'] and len(point) <= 4096:
                if not devices[name]['mounts']:
                    devices[name]['options'] = printable(parts[5], 200)
                    devices[name]['mounted_as'] = (octal(parts[3]), parts[5], parts[parts.index('-') + 3] if parts.index('-') + 3 < len(parts) else '')
                    devices[name]['fs'] = devices[name]['fs'] or printable(parts[parts.index('-') + 1], 32)
                devices[name]['mounts'].append(point)
        for line in self.read('/proc/swaps', required=True, absent=True).split('\n')[1:]:
            name = self.kernel(octal(line.split()[0])) if line.split() else ''
            if name in devices:
                devices[name]['swap'] = True
        return mounted

    def table(self):
        try:
            fd = os.open(self.path('/etc/fstab'), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return None
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(handle.fileno())
            data = handle.read(MAX_TABLE + 1)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022 or len(data) > MAX_TABLE:
            return None
        try:
            return data.decode('utf-8').split('\n')
        except UnicodeError:
            return None

    def named(self, spec, devices, protected=False):
        key, _, value = spec.partition('=')
        value = value.strip('"\'')
        if key == 'UUID' and value:
            found = [name for name, device in devices.items() if device['uuid'].lower() == value.lower()]
        elif key == 'LABEL' and value:
            found = [name for name, device in devices.items() if device['label'] == octal(value)]
        elif key in ('PARTUUID', 'PARTLABEL') and re.fullmatch(r'[A-Za-z0-9_.-]{1,72}', value):
            found = [self.kernel('/dev/disk/by-' + key.lower() + '/' + value)]
            if key == 'PARTUUID':
                matches = [name for name, device in devices.items() if device['partuuid'].lower() == value.lower()]
                if protected and len(matches) > 1:
                    for name in matches:
                        devices[name]['uncertain'] = True
                if found[0] not in devices:
                    found = matches
        else:
            found = [self.kernel(octal(spec))]
        return found[0] if len(found) == 1 and found[0] in devices else ''

    def entries(self, lines, devices):
        result = []
        for index, line in enumerate(lines or []):
            fields = line.split()
            if len(fields) >= 2 and not fields[0].startswith('#'):
                point = octal(fields[1])
                name = self.named(fields[0], devices, self.system_mount(point))
                if name:
                    result.append((index, name, point, fields[2] if len(fields) > 2 else ''))
        return result

    def system_mount(self, point):
        base = point.rstrip('/')
        return any(path == base or path.startswith(base + '/') for path in self.important)

    def below(self, devices, name, seen=None):
        seen = set() if seen is None else seen
        for child in devices[name]['children']:
            if child not in seen:
                seen.add(child)
                self.below(devices, child, seen)
        return seen

    def gap(self, devices, name):
        device = devices[name]
        start, sectors = self.number('/sys/class/block/' + name + '/start'), self.number('/sys/class/block/' + name + '/size')
        if device['type'] != 'part' or not device['parent'] or not start or not sectors:
            return 0
        limit = self.number('/sys/class/block/' + device['parent'] + '/size') - 34
        for other in devices[device['parent']]['children']:
            begin = self.number('/sys/class/block/' + other + '/start')
            if other != name and devices[other]['type'] == 'part' and begin > start:
                limit = min(limit, begin)
        return max(0, limit - start - sectors) * SECTOR

    def unallocated(self, devices, name):
        parts = sorted((self.number('/sys/class/block/' + child + '/start'), self.number('/sys/class/block/' + child + '/size'))
                       for child in devices[name]['children'] if devices[child]['type'] == 'part')
        if devices[name]['type'] != 'disk' or not parts:
            return 0
        total, position = 0, 0
        for start, sectors in parts + [(self.number('/sys/class/block/' + name + '/size'), 0)]:
            if start - position > 4096:
                total += start - position
            position = max(position, start + sectors)
        return total * SECTOR

    def volume_space(self):
        lvs = self.find('lvs')
        if not lvs:
            return {}
        try:
            code, output, error = self.run([lvs, '--noheadings', '--nosuffix', '--units', 'b', '--separator', '|', '-o', 'lv_dm_path,vg_free'], None, 15)
        except Error:
            return {}
        result = {}
        for line in output.decode('utf-8', 'replace').split('\n') if code == 0 else []:
            path, _, free = line.strip().partition('|')
            if path.startswith('/dev/mapper/') and free.isdigit():
                result[path[len('/dev/mapper/'):]] = int(free)
        return result

    def collect(self):
        devices = self.listing()
        mounted = self.mounts(devices)
        lines = self.table()
        for index, name, point, system in self.entries(lines, devices):
            if system != 'swap' and point.startswith('/'):
                devices[name]['table'].append(point)
        tools = {name: bool(self.find(name)) for name in ('mount', 'umount', 'growpart', 'resize2fs', 'xfs_growfs', 'btrfs', 'pvresize',
                                                         'lvextend', 'e2fsck', 'xfs_repair', 'smartctl', 'mkfs.ext4', 'mkfs.xfs', 'mkfs.btrfs')}
        systems = [name for name in SYSTEMS if tools[SYSTEMS[name]['make'][0]]]
        volumes = self.volume_space() if tools['lvextend'] else {}
        for name, device in devices.items():
            below = self.below(devices, name)
            fs, leaf, is_mounted = device['fs'], not device['children'], bool(device['mounts'])
            device['system'] = any(self.system_mount(point) for item in below | {name} for point in devices[item]['mounts'] + devices[item]['table'])
            device['unallocated'] = self.unallocated(devices, name)
            device['total'] = device['used'] = device['free'] = device['inodes'] = device['inodes_free'] = -1
            if is_mounted:
                try:
                    usage = self.space(self.path(device['mounts'][0]))
                    device['total'], device['free'] = usage.f_blocks * usage.f_frsize, usage.f_bavail * usage.f_frsize
                    device['used'] = (usage.f_blocks - usage.f_bfree) * usage.f_frsize
                    if getattr(usage, 'f_files', 0) > 0:
                        device['inodes'], device['inodes_free'] = usage.f_files, usage.f_favail
                except OSError:
                    pass
            grows = is_mounted and not device['ro'] and fs in GROW and tools[GROW[fs]]
            behind = self.gap(devices, name)
            device['grow'], device['grow_kind'] = 0, ''
            if behind >= MINIMUM_GROWTH and tools['growpart'] and not device['ro'] and (grows or (fs == 'LVM2_member' and tools['pvresize'])):
                device['grow'], device['grow_kind'] = behind, 'partition'
            elif grows and device['type'] == 'lvm' and volumes.get(device['title'], 0) >= MINIMUM_GROWTH and MAPPER_NAME.fullmatch(device['title']):
                device['grow'], device['grow_kind'] = volumes[device['title']], 'volume'
            elif grows and device['total'] >= 0 and device['size'] - device['total'] > max(256 * 1024 * 1024, device['size'] // 10):
                device['grow'], device['grow_kind'] = device['size'] - device['total'], 'filesystem'
            twins = sum(1 for other in devices.values() if other['uuid'] and other['uuid'].lower() == device['uuid'].lower())
            device['persist'] = bool(lines is not None and not device['system'] and fs in MOUNTABLE and IDENTIFIER.fullmatch(device['uuid']) and twins == 1)
            actions = []
            if is_mounted and not device['system'] and tools['umount']:
                actions.append('unmount')
            if not is_mounted and leaf and not device['swap'] and fs in MOUNTABLE and tools['mount']:
                actions.append('mount')
            if (leaf and not is_mounted and not device['swap'] and not device['system'] and not device['ro'] and systems
                    and fs not in ('LVM2_member', 'linux_raid_member', 'crypto_LUKS') and device['size'] >= 16 * 1024 * 1024):
                actions.append('format')
            if lines is not None and not device['system'] and (device['table'] or (is_mounted and device['persist'])):
                actions.append('startup')
            if device['grow']:
                actions.append('grow')
            if (device['type'] == 'disk' and tools['smartctl']) or (leaf and not is_mounted and not device['swap'] and fs in CHECK and tools[CHECK[fs][0]]):
                actions.append('check')
            device['actions'] = [] if device['uncertain'] else actions
        return devices, mounted, lines, systems, sorted(name for name, found in tools.items() if not found)

    def state(self, collected=None):
        devices, mounted, lines, systems, missing = collected or self.collect()
        shown, identity = [], []
        for device in devices.values():
            item = {key: value for key, value in device.items() if key not in ('children', 'table', 'grow_kind', 'kernel', 'uncertain', 'mounted_as', 'partuuid')}
            item['startup'] = bool(device['table'])
            shown.append(item)
            identity.append([device['name'], device['parent'], device['type'], device['size'], device['fs'], device['uuid'], device['partuuid'],
                             device['mounts'], device['swap'], device['table'], device['actions'], device['kernel'], device['serial'],
                             device['model'], device['grow'], device['grow_kind'], device['persist']])
        return {'ok': True, 'user': self.login.get('user', ''), 'devices': shown, 'systems': systems, 'missing': missing,
                'snapshot': hashlib.sha256(encoded(identity)).hexdigest()}

    def mount_point(self, value, mounted):
        problem = 'The mount point is not allowed. Use an empty folder such as /mnt/data.'
        if (not isinstance(value, str) or not MOUNT_POINT.fullmatch(value) or os.path.normpath(value) != value or '//' in value or value in RESERVED
                or any(value.startswith(folder + '/') for folder in VIRTUAL) or any(part.startswith('.') for part in value.split('/')[1:])
                or value in mounted or self.system_mount(value)):
            fail(problem, 'invalid')
        current = self.root
        for part in value.split('/')[1:]:
            current = os.path.join(current, part)
            if os.path.islink(current) or (os.path.lexists(current) and not os.path.isdir(current)):
                fail(problem, 'invalid')
            if os.path.lexists(current):
                info = os.lstat(current)
                if info.st_uid != self.owner or info.st_mode & 0o022:
                    fail(problem, 'invalid')
            if not os.path.lexists(current):
                os.mkdir(current)
                os.chmod(current, 0o755)
        if os.listdir(current):
            fail(problem, 'invalid')

    def change_table(self, edit):
        path = self.path('/etc/fstab')
        lock = os.open(os.path.join(os.path.dirname(path), '.fstab.nito.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            for attempt in range(50):
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                fail('The server operation could not be completed safely.', 'refused')
            previous = self.table()
            if previous is None:
                fail('The server operation could not be completed safely.', 'refused')
            lines = edit(list(previous))
            if lines is not None and lines != previous:
                self.write_table(previous, lines)
        finally:
            os.close(lock)

    def write_table(self, previous, lines):
        path = self.path('/etc/fstab')
        mode = stat.S_IMODE(os.stat(path).st_mode)
        for target, content in ((path + '.nito', previous), (path, lines)):
            temporary = os.path.join(os.path.dirname(path), '.fstab.nito-' + secrets.token_hex(8))
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                with os.fdopen(fd, 'wb') as handle:
                    handle.write('\n'.join(content).encode('utf-8'))
                    handle.flush()
                    os.fchmod(handle.fileno(), mode)
                    os.fsync(handle.fileno())
                if target == path and self.table() != previous:
                    os.unlink(temporary)
                    fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
                os.replace(temporary, target)
            except OSError:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                fail('The server operation could not be completed safely.', 'refused')
        directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        systemctl = self.find('systemctl')
        if systemctl and os.path.isdir(self.path('/run/systemd/system')):
            try:
                self.run([systemctl, 'daemon-reload'], None, 20)
            except Error:
                pass

    def taken(self, lines, devices, device, point):
        for line in lines or []:
            fields = line.split()
            if len(fields) >= 2 and not fields[0].startswith('#') and octal(fields[1]) == point and self.named(fields[0], devices) != device['name']:
                return True
        return False

    @staticmethod
    def kept_options(device):
        if not device.get('mounted_as'):
            return []
        root, options, system = device['mounted_as']
        kept = [word for word in options.split(',') if word in ('ro', 'nosuid', 'nodev', 'noexec', 'noatime')]
        volume = [word for word in system.split(',') if word.startswith('subvol=') and re.fullmatch(r'subvol=/[^\s,\\]{0,200}', word)]
        if device['fs'] == 'btrfs' and root != '/':
            if not volume or volume[0][7:] != root:
                fail('This action is not available for this device on this server.', 'blocked')
            kept += volume
        elif root != '/':
            fail('This action is not available for this device on this server.', 'blocked')
        return kept

    def table_add(self, devices, device, point, options=()):
        if not device['persist']:
            fail('This action is not available for this device on this server.', 'blocked')

        def edit(lines):
            if any(owner == device['name'] and where == point for index, owner, where, system in self.entries(lines, devices)):
                return None
            if self.taken(lines, devices, device, point):
                fail('The mount point is not allowed. Use an empty folder such as /mnt/data.', 'invalid')
            if lines and lines[-1] == '':
                lines.pop()
            check = '2' if device['fs'] in ('ext2', 'ext3', 'ext4') else '0'
            return lines + ['UUID=' + device['uuid'] + ' ' + fstab_field(point) + ' ' + device['fs'] + ' ' + ','.join(['defaults', 'nofail'] + list(options))
                            + ' 0 ' + check, '']
        self.change_table(edit)

    def table_remove(self, devices, name):
        def edit(lines):
            drop = {index for index, owner, point, system in self.entries(lines, devices) if owner == name and not self.system_mount(point)}
            return [line for index, line in enumerate(lines) if index not in drop] if drop else None
        if self.table() is not None:
            self.change_table(edit)

    def settle(self):
        udevadm = self.find('udevadm')
        if udevadm:
            try:
                self.run([udevadm, 'settle', '--timeout=5'], None, 10)
            except Error:
                pass

    def grow_system(self, device, path):
        fs = device['fs']
        if fs == 'LVM2_member':
            self.step([self.program('pvresize'), path])
        elif fs == 'xfs':
            self.step([self.program('xfs_growfs'), device['mounts'][0]])
        elif fs == 'btrfs':
            self.step([self.program('btrfs'), 'filesystem', 'resize', 'max', device['mounts'][0]])
        else:
            self.step([self.program('resize2fs'), path])

    def check(self, device, path):
        if device['type'] == 'disk' and (self.find('smartctl') or device['fs'] not in CHECK):
            code, output, error = self.run([self.program('smartctl'), '-H', path], None, 30)
            text = printable(output or error, 2000)
            good = bool(re.search(r'result: PASSED|Health Status: OK', text))
            bad = bool(code & 8) or 'FAILED' in text
            return {'device': device['name'], 'ok': False if bad else True if good else None, 'output': text}
        arguments = CHECK[device['fs']]
        code, output, error = self.run([self.program(arguments[0])] + list(arguments[1:]) + [path], None, max(2, min(STEP_SECONDS, self.deadline - time.monotonic())))
        return {'device': device['name'], 'ok': code == 0, 'output': printable(output + b'\n' + error, 2000)}

    def apply(self, request):
        action = request.get('action')
        devices, mounted, lines, systems, missing = self.collect()
        if not isinstance(action, dict) or not isinstance(action.get('device'), str) or not isinstance(request.get('snapshot'), str):
            fail('The server management request is invalid.', 'invalid')
        if request['snapshot'] != self.state((devices, mounted, lines, systems, missing))['snapshot']:
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
        device, kind = devices.get(action['device']), action.get('kind')
        if not device or kind not in ('mount', 'unmount', 'startup', 'format', 'grow', 'check'):
            fail('The server management request is invalid.', 'invalid')
        if kind not in device['actions']:
            fail('This action is not available for this device on this server.', 'blocked')
        path, result = '/dev/' + device['name'], None
        if kind == 'mount':
            point, keep = action.get('point'), action.get('startup')
            if keep not in (True, False, None) or (keep is True and not device['persist']):
                fail('This action is not available for this device on this server.', 'blocked')
            self.mount_point(point, mounted)
            if keep is True and self.taken(lines, devices, device, point):
                fail('The mount point is not allowed. Use an empty folder such as /mnt/data.', 'invalid')
            self.unchanged(device)
            self.step([self.program('mount'), path, point])
            if keep is True:
                self.table_add(devices, device, point)
        elif kind == 'unmount':
            for point in sorted(device['mounts'], key=len, reverse=True):
                self.step([self.program('umount'), point])
            if action.get('startup') is False:
                self.table_remove(devices, device['name'])
        elif kind == 'startup':
            if action.get('enable') is True and device['mounts']:
                if len(device['mounts']) != 1:
                    fail('This action is not available for this device on this server.', 'blocked')
                self.table_add(devices, device, device['mounts'][0], self.kept_options(device))
            elif action.get('enable') is False:
                self.table_remove(devices, device['name'])
            else:
                fail('The server management request is invalid.', 'invalid')
        elif kind == 'format':
            system, label = action.get('system'), action.get('label', '')
            if system not in systems or not isinstance(label, str) or not LABEL.fullmatch(label):
                fail('The server management request is invalid.', 'invalid')
            self.unchanged(device)
            if not self.unused(path):
                fail('This action is not available for this device on this server.', 'blocked')
            self.table_remove(devices, device['name'])
            wipefs = self.find('wipefs')
            if wipefs:
                self.step([wipefs, '-a', path])
            make = SYSTEMS[system]['make']
            self.step([self.program(make[0])] + list(make[1:]) + ([SYSTEMS[system]['label'], label] if label else []) + [path])
            self.settle()
        elif kind == 'grow':
            if action.get('amount') != device['grow']:
                fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
            self.unchanged(device)
            if device['grow_kind'] == 'partition':
                number = self.number('/sys/class/block/' + device['name'] + '/partition')
                if not number:
                    fail('The server management request is invalid.', 'invalid')
                growpart, disk = self.program('growpart'), '/dev/' + device['parent']
                self.step([growpart, '--dry-run', disk, str(number)])
                self.step([growpart, disk, str(number)])
                self.settle()
            elif device['grow_kind'] == 'volume':
                self.step([self.program('lvextend'), '-L', '+%db' % device['grow'], '/dev/mapper/' + device['title']])
            self.grow_system(device, path)
        else:
            result = self.check(device, path)
        state = self.state()
        if result:
            state['check'] = result
        return state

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
    disks = None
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
            disks = Disks(login)
            response = disks.state() if request['op'] == 'inspect' else disks.apply(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code, 'detail': error.detail}
        if disks is not None and error.code in ('refused', 'changed', 'blocked', 'invalid', 'timeout'):
            try:
                response['state'] = disks.state()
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
