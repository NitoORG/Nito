import contextlib
import tempfile

TOPICS = ('updates',)
TIMER = 'nito-updates.timer'
SERVICE = 'nito-updates.service'
UNIT_DIR = 'etc/systemd/system/'
SCHEDULE_DIR = 'etc/nito-updates/'
CONFIG = SCHEDULE_DIR + 'schedule.json'
RUNNER = SCHEDULE_DIR + 'runner.py'
SECURITY_RUNNER = JOB_DIRECTORY + '/security.py'
LAST = SCHEDULE_DIR + 'last.json'
CRON = 'etc/cron.d/nito-updates'
DEFAULTS = dict(enabled=False, interval=24, time='03:00', weekday=1, security=False, reboot=False)
INVALID = 'The server management request is invalid.'
UNSAFE = 'The server operation could not be completed safely.'
BUSY = 'An update is already running on this server.'

def schedule_options(options):
    if (not isinstance(options, dict) or set(options) != set(DEFAULTS)
            or any(type(options[k]) is not bool for k in ('enabled', 'security', 'reboot'))
            or type(options['interval']) is not int or options['interval'] not in (6, 12, 24, 168)
            or type(options['weekday']) is not int or not 1 <= options['weekday'] <= 7
            or not isinstance(options['time'], str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', options['time'])):
        fail(INVALID, 'refused')
    return options

def timer_data(options):
    schedule_options(options)
    interval = options['interval']
    hour, minute = options['time'].split(':')
    day = ''
    if interval == 168:
        day = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')[options['weekday'] - 1] + ' '
    elif interval < 24:
        hour = ','.join('%02d' % h for h in range(int(hour) % interval, 24, interval))
    return ('[Unit]\nDescription=Nito automatic updates\n[Timer]\nOnCalendar=' + day + '*-*-* ' + hour + ':' + minute +
            ':00\nAccuracySec=1min\nPersistent=false\n[Install]\nWantedBy=timers.target\n').encode()

class ReleaseUpgrade:
    def __init__(self, root='/', owner=0):
        self.root, self.owner = os.path.abspath(root), owner

    def path(self, path):
        return os.path.join(self.root, path)

    def read(self, path):
        try:
            with open(self.path(path), 'rb') as f:
                return f.read(65536).decode('utf-8', 'replace')
        except FileNotFoundError:
            return ''

    def program(self, name):
        for folder in ('usr/sbin','usr/bin','sbin','bin'):
            path = self.path(folder + '/' + name)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                if self.trusted(path) and self.trusted(os.path.realpath(path)):
                    return path
        return ''

    def trusted(self, path):
        while path != self.root:
            if not path.startswith(self.root.rstrip('/') + '/'):
                return False
            info = os.lstat(path)
            if info.st_uid != self.owner or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
                return False
            path = os.path.dirname(path)
        return True

    def sources(self):
        parts = 'etc/apt/sources.list.d/'
        files = ['etc/apt/sources.list']
        if os.path.isdir(self.path(parts)):
            files.extend(parts + n for n in sorted(os.listdir(self.path(parts))) if n.endswith(('.sources','.list')))
        result = {}
        suites = set()
        for name in files:
            if not os.path.lexists(self.path(name)):
                continue
            info = os.lstat(self.path(name))
            if (not stat.S_ISREG(info.st_mode) or not self.trusted(self.path(name))
                    or os.path.realpath(self.path(name)) != self.path(name)
                    or info.st_size > 65535 or info.st_nlink != 1):
                return {}
            text = self.read(name)
            if '\ufffd' in text or '\x00' in text:
                return {}
            lines = [row.partition('#')[0].strip() for row in text.splitlines()]
            active = [row for row in lines if row]
            if not active:
                continue
            sections = []
            key = '/usr/share/keyrings/debian-archive-keyring.gpg'
            if name.endswith('.sources'):
                for section in re.split(r'\n{2,}', '\n'.join(lines).strip()):
                    fields = {}
                    for row in section.splitlines():
                        k, _, v = row.partition(':')
                        if k in fields or k not in ('Types','URIs','Suites','Components','Signed-By','Architectures'):
                            return {}
                        fields[k] = v.strip()
                    if fields.get('Signed-By', key) != key:
                        return {}
                    sections.append((fields.get('Types','').split(), fields.get('URIs',''), fields.get('Suites','').split()))
            else:
                for row in active:
                    values = row.replace('[signed-by=' + key + ']', '').split()
                    if len(values) < 4:
                        return {}
                    sections.append(([values[0]], values[1], [values[2]]))
            for types, uri, names in sections:
                if not names or not types or set(types) - {'deb','deb-src'}:
                    return {}
                for suite in names:
                    if suite not in ('bookworm','bookworm-security','bookworm-updates'):
                        return {}
                    repo = '(?:deb|security).debian.org/debian-security' if suite.endswith('-security') else 'deb.debian.org/debian'
                    if not re.fullmatch('https?://' + repo.replace('.', r'\.') + '/?', uri):
                        return {}
                    if 'deb' in types:
                        suites.add(suite)
            result[name] = text
        return result if {'bookworm','bookworm-security'} <= suites else {}

    def plan(self):
        info = dict(re.findall(r'(?m)^([A-Z_]+)=["\x27]?([a-z0-9._-]+)["\x27]?$', self.read('etc/os-release')))
        distro, version = info.get('ID',''), info.get('VERSION_ID','')
        model = self.read('proc/device-tree/model') or self.read('sys/firmware/devicetree/base/model')
        if distro == 'raspbian' or 'Raspberry Pi' in model or any(os.path.exists(self.path(p)) for p in (
                'etc/rpi-issue','etc/apt/sources.list.d/raspi.list','etc/apt/sources.list.d/raspi.sources')):
            return {'kind':'pi'}
        if self.program('pveversion') or os.path.isdir(self.path('etc/pve')):
            return {'kind':'proxmox'}
        if distro in ('arch','manjaro','gentoo','opensuse-tumbleweed','opensuse-slowroll','void','endeavouros','cachyos','garuda','kali'):
            return {'kind':'rolling'}
        if (os.path.exists(self.path('run/ostree-booted')) or os.path.exists(self.path('.dockerenv'))
                or os.path.exists(self.path('run/.containerenv'))
                or os.path.exists(self.path('run/systemd/container'))):
            return {'kind':'manual'}
        sources, target, tool = {}, '', ''
        if distro == 'debian' and version == '12' and info.get('VERSION_CODENAME') == 'bookworm':
            sources = self.sources()
            if not sources or os.uname().machine not in ('x86_64','aarch64'):
                return {'kind':'sources'}
            tool, target = 'apt-get', 'Debian 13 (Trixie)'
        elif distro == 'ubuntu':
            tool = 'do-release-upgrade'
        elif distro == 'fedora' and re.fullmatch('[0-9]{2}', version):
            tool, target = 'dnf', str(int(version) + 1)
        elif distro in ('rhel','almalinux','ol','cloudlinux') and version.split('.')[0] in ('8','9'):
            tool = 'leapp'
        elif distro == 'opensuse-leap':
            tool = 'opensuse-migration-tool'
        elif distro in ('sles','sled'):
            tool = 'zypper'
        if not tool:
            return {'kind':'manual'}
        program = self.program(tool)
        if not program:
            return {'kind':'missing','tool':tool}
        state = [info, self.read('proc/sys/kernel/random/boot_id'), sources, target, program]
        return dict(kind='upgrade', tool=tool, target=target, stamp=hashlib.sha256(json.dumps(state,sort_keys=True).encode()).hexdigest())

    def debian(self, apt, stamp):
        import shutil
        dpkg = self.program('dpkg')
        if (not dpkg or subprocess.check_output([dpkg,'--audit']).strip()
                or subprocess.check_output([self.program('apt-mark'),'showhold']).strip()
                or os.path.exists(self.path('etc/apt/preferences'))
                or glob.glob(self.path('etc/apt/preferences.d/*'))):
            raise RuntimeError('Check dpkg, held packages and APT preferences.')
        update = [apt,'-o','APT::Update::Error-Mode=any','update']
        subprocess.check_call(update)
        if re.search(rb'(?m)^(Inst|Remv) ', subprocess.check_output([apt,'-s','dist-upgrade'])):
            raise RuntimeError('Install the remaining Bookworm updates first.')
        sources = self.sources()
        if not sources or self.plan().get('stamp') != stamp:
            raise RuntimeError('APT sources changed.')
        def replace(path, text):
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                    os.fchmod(fd, stat.S_IMODE(os.stat(path).st_mode))
                    stream.write(text)
                    stream.flush()
                    os.fsync(fd)
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        with tempfile.TemporaryDirectory(dir=self.path('var/tmp')) as folder:
            os.chmod(folder, 0o755)
            parts = os.path.join(folder, 'sources')
            os.mkdir(parts, mode=0o755)
            os.chmod(parts, 0o755)
            for name, old in sources.items():
                with open(os.path.join(parts,os.path.basename(name)), 'x', encoding='utf-8') as stream:
                    os.fchmod(stream.fileno(), 0o644)
                    stream.write('\n'.join(row.partition('#')[0].replace('bookworm','trixie') for row in old.splitlines()) + '\n')
            if len(os.listdir(parts)) != len(sources):
                raise RuntimeError('Check APT sources.')
            lists = os.path.join(folder, 'lists')
            os.makedirs(os.path.join(lists,'partial'))
            os.chmod(lists, 0o755)
            isolated = [apt,'-o','Dir::Etc::sourcelist=-','-o','Dir::Etc::sourceparts=' + parts,
                        '-o','Dir::State::lists=' + lists, '-o','Dir::Cache::pkgcache=', '-o','Dir::Cache::srcpkgcache=']
            subprocess.check_call(isolated + update[1:])
            preview = subprocess.check_output(isolated + ['-s','dist-upgrade']).decode('utf-8','replace')
            print(preview, flush=True)
            if not re.search(r'(?m)^Inst base-files .*?\(13[.+]', preview) or re.search(
                    r'(?m)^Remv (?:linux-image|openssh|sudo|systemd|libc6\b|apt\b|dpkg\b|grub|cryptsetup|network-manager|ifupdown|initramfs|postgresql)', preview):
                raise RuntimeError('Review the release and critical package removals.')
            if input('Type TRIXIE to start the upgrade: ').strip() != 'TRIXIE':
                raise RuntimeError('Cancelled.')
        if self.plan().get('stamp') != stamp:
            raise RuntimeError('APT sources changed.')
        backup = tempfile.mkdtemp(prefix='nito-bookworm-', dir=self.path('var/backups'))
        print('APT backup', backup, flush=True)
        changed = []
        try:
            for name, old in sources.items():
                target = self.path(name)
                if self.read(name) != old:
                    raise RuntimeError('APT sources changed.')
                copy = os.path.join(backup, name)
                os.makedirs(os.path.dirname(copy), exist_ok=True)
                shutil.copy2(target, copy)
                new = ''.join(row.partition('#')[0].replace('bookworm','trixie') + ''.join(row.partition('#')[1:])
                              for row in old.splitlines(True))
                replace(target, new)
                changed.append(name)
            subprocess.check_call(update)
            actual = subprocess.check_output([apt,'-s','dist-upgrade']).decode('utf-8','replace')
            if [x for x in actual.splitlines() if x.startswith(('Inst ','Remv '))] != [x for x in preview.splitlines() if x.startswith(('Inst ','Remv '))]:
                raise RuntimeError('The upgrade plan changed. Check again.')
        except BaseException:
            for name in changed:
                replace(self.path(name), sources[name])
            if changed:
                subprocess.call(update)
            raise
        subprocess.check_call([apt,'upgrade'])
        subprocess.check_call([apt,'dist-upgrade'])
        subprocess.check_call([dpkg,'--audit'])
        print('Review the output before rebooting.')

    def run(self, stamp):
        import fcntl
        if os.geteuid() or not sys.stdin.isatty():
            raise RuntimeError('An administrator terminal is required.')
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C', HOME='/root')
        os.environ.pop('DEBIAN_FRONTEND',None)
        os.chdir('/')
        directory = self.path('run/nito-system')
        os.makedirs(directory, mode=0o700, exist_ok=True)
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
            raise RuntimeError('Unsafe job directory.')
        with open(os.path.join(directory, 'automatic'), 'a') as timer, open(os.path.join(directory, 'package-start'), 'a') as lock:
            fcntl.flock(timer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            plan = self.plan()
            if not stamp or plan.get('stamp') != stamp:
                raise RuntimeError('Server changed. Check again.')
            if (json.loads(self.read('etc/nito-updates/schedule.json') or '{}').get('enabled')
                    or os.path.exists(self.path('run/reboot-required'))
                    or os.path.exists(self.path('system-update'))
                    or (self.read('run/nito-system/kind') and not self.read('run/nito-system/exit'))):
                raise RuntimeError('Check updates and pending restarts first.')
            for directory in ('','var','usr'):
                disk = os.statvfs(self.path(directory))
                if disk.f_flag & os.ST_RDONLY or disk.f_bavail * disk.f_frsize < 2 * 1024**3:
                    raise RuntimeError('Check available disk space.')
            self.start(plan['tool'], self.program(plan['tool']), plan, stamp)

    def start(self, tool, app, plan, stamp):
        if tool == 'apt-get':
            self.debian(app,stamp)
        elif tool == 'do-release-upgrade':
            if subprocess.call([app, '-c']) != 0:
                raise RuntimeError('No new release was found for this server.')
            subprocess.check_call([app])
        elif tool == 'dnf':
            code = subprocess.call([app,'--refresh','check-update'])
            if code == 100:
                raise RuntimeError('Install the available updates first.')
            if code:
                raise RuntimeError('dnf could not check for updates. See the output above.')
            subprocess.check_call([app,'system-upgrade','download','--releasever',plan['target']])
            if input('Type REBOOT to install the downloaded upgrade: ').strip() == 'REBOOT':
                subprocess.check_call([app,'system-upgrade','reboot'])
        elif tool == 'leapp':
            subprocess.check_call([app,'preupgrade'])
            print('Review /var/log/leapp/leapp-report.txt and resolve any warnings before continuing.')
            if input('Type UPGRADE to continue: ').strip() == 'UPGRADE':
                subprocess.check_call([app,'upgrade'])
                print('Review the report before rebooting.')
        elif tool == 'zypper':
            subprocess.check_call([app,'migration'])
        elif tool == 'opensuse-migration-tool':
            subprocess.check_call([app])

class UpdateSystem(System):
    def schedule_available(self):
        return bool(self.tool('systemctl') and os.path.isdir(self.path('run/systemd/system'))
                    and os.path.isdir(self.path(UNIT_DIR)))

    def runner_command(self):
        python = self.trusted(sys.executable)
        if not python or not re.fullmatch(r'/[A-Za-z0-9_./-]+', python):
            fail(UNSAFE, 'refused')
        return python + ' -I /' + RUNNER + ' --automatic'

    def service_data(self):
        return ('[Unit]\nDescription=Nito automatic updates\nAfter=network-online.target\nWants=network-online.target\n'
                '[Service]\nType=oneshot\nExecStart=' + self.runner_command() +
                '\nTimeoutStartSec=infinity\nUMask=0077\nLimitCORE=0\n').encode()

    def directory(self, name):
        info = os.lstat(self.path(name.rstrip('/')))
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner or info.st_mode & (0o077 if name == SCHEDULE_DIR else 0o022):
            fail(UNSAFE, 'refused', name)

    def read_schedule(self, name):
        try:
            fd = os.open(self.path(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_nlink != 1
                    or info.st_mode & 0o022 or info.st_size > 144 * 1024):
                fail(UNSAFE, 'refused', name)
            return handle.read(144 * 1024)

    def write_schedule(self, name, data):
        path = self.path(name)
        if data is None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            return
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.nito-')
        try:
            with os.fdopen(fd, 'wb') as handle:
                if name.startswith(UNIT_DIR) or name == CRON:
                    os.fchmod(fd, 0o644)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    @contextlib.contextmanager
    def guard_schedule(self, name='automatic'):
        folder = self.job_folder(True)
        with open(os.path.join(folder, name), 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fail(BUSY, 'refused')
            yield

    def options(self):
        if not os.path.lexists(self.path(SCHEDULE_DIR.rstrip('/'))):
            return dict(DEFAULTS)
        self.directory(SCHEDULE_DIR)
        raw = self.read_schedule(CONFIG)
        if not raw:
            fail(UNSAFE, 'refused', CONFIG)
        return schedule_options(json.loads(raw))

    def ctl(self, *args):
        return self.changed([self.need('systemctl'), *args])

    def timer_status(self):
        ctl = self.need('systemctl')
        return (self.text([ctl, 'is-enabled', '--quiet', TIMER])[0] == 0,
                self.text([ctl, 'is-active', '--quiet', TIMER])[0] == 0)

    def cron_package(self):
        if self.tool('cron') or self.tool('crond'):
            return '', []
        name, tool = self.package_manager()
        if name == 'apt':
            wait = ['-o', 'DPkg::Lock::Timeout=600'] if self.waits(name, tool) else []
            return 'cron', [tool, '-y', *wait, 'install', 'cron']
        if name == 'apk':
            return 'cronie cronie-openrc', [tool, '--wait', '3600', 'add', 'cronie', 'cronie-openrc']
        if name == 'emerge':
            return 'sys-process/cronie', [tool, '--ask=n', '--quiet-build=y', '--color=n', '--nospinner', 'sys-process/cronie']
        args = {'zypper': ['--non-interactive', 'install'], 'pacman': ['-S', '--noconfirm', '--needed'],
                'xbps': ['-S', '-y'], 'dnf': ['-y', 'install'], 'yum': ['-y', 'install'],
                'microdnf': ['-y', 'install'], 'tdnf': ['-y', 'install']}
        if name in args:
            return 'cronie', [tool, *args[name], 'cronie']
        return None, []

    def cron_table(self):
        daemon = self.tool('cron') or self.tool('crond')
        return bool(daemon and (os.path.basename(os.path.realpath(daemon)) == 'busybox'
                                or not os.path.isdir(self.path('etc/cron.d'))))

    def cron_running(self):
        with contextlib.suppress(OSError):
            for pid in os.listdir(self.path('proc')):
                if pid.isdigit() and self.process(int(pid))[0] in ('cron', 'crond', 'cronie'):
                    with contextlib.suppress(OSError):
                        if os.stat(self.path('proc/' + pid)).st_uid == self.owner:
                            return True
        return False

    def start_cron(self):
        names = ('cronie', 'cron', 'crond')
        init = next((name for name in names if os.path.isfile(self.path('etc/init.d/' + name))), None)
        if init and self.tool('rc-service') and self.tool('rc-update'):
            self.changed([self.need('rc-update'), 'add', init, 'default'])
            if not self.cron_running():
                self.changed([self.need('rc-service'), init, 'start'])
        elif init and self.tool('service') and self.tool('update-rc.d'):
            self.changed([self.need('update-rc.d'), init, 'enable'])
            if not self.cron_running():
                self.changed([self.need('service'), init, 'start'])
        elif self.tool('sv') and os.path.isdir(self.path('etc/sv/cronie')):
            link = self.path('var/service/cronie')
            if not os.path.lexists(link):
                self.directory('etc/sv/cronie')
                self.directory(os.path.relpath(os.path.realpath(self.path('var/service')), self.root))
                os.symlink(self.path('etc/sv/cronie'), link)
            if os.path.realpath(link) != os.path.realpath(self.path('etc/sv/cronie')):
                fail(UNSAFE, 'refused')
            self.runit_wait(link)
            self.changed([self.need('sv'), 'up', link])
        if not self.cron_running():
            fail('A required server program is unavailable.', 'refused', 'cron')

    def cron_line(self, options):
        if not options['enabled']:
            return None
        hour, minute = map(int, options['time'].split(':'))
        step = options['interval']
        hours = ','.join(str(h) for h in range(hour % step, 24, step)) if step < 24 else str(hour)
        day = str(options['weekday'] % 7) if step == 168 else '*'
        user = '' if self.cron_table() else 'root '
        return ('%d %s * * %s %s%s\n' % (minute, hours, day, user, self.runner_command())).encode()

    def root_table(self):
        code, data, error = self.run([self.need('crontab'), '-l'], None, 15)
        if code == 1 and not data and error.strip().lower() in (b'no crontab for root', b'crontab: no crontab for root'):
            return b''
        if code or error or len(data) > 1024 * 1024 or (data and not data.endswith(b'\n')) or b'\0' in data:
            fail(UNSAFE, 'refused', 'crontab')
        return data

    def cron_entry(self):
        if not self.cron_table():
            self.directory('etc/cron.d')
            return self.read_schedule(CRON), None
        data = self.root_table()
        entries = [line for line in data.splitlines(True) if RUNNER.encode() in line]
        if len(entries) > 1:
            fail(UNSAFE, 'refused', 'crontab')
        return entries[0] if entries else None, data

    def write_cron(self, current, previous, table):
        if self.cron_entry() != (previous, table):
            fail(UNSAFE, 'refused', 'cron')
        if table is None:
            self.write_schedule(CRON, current)
        else:
            data = table.replace(previous, current or b'', 1) if previous else table + (current or b'')
            if self.run([self.need('crontab'), '-'], data, 20)[0]:
                fail(UNSAFE, 'refused', 'crontab')

    def configure_cron(self, options, install):
        self.directory('etc')
        previous = self.options()
        names = [CONFIG, RUNNER]
        old = [self.read_schedule(name) for name in names]
        fresh = old[0] is None
        if fresh != (old[1] is None) or (fresh and not install) or os.path.lexists(self.path(UNIT_DIR + TIMER)):
            fail(UNSAFE, 'refused')
        package, args = self.cron_package()
        if not install or not package:
            entry, table = self.cron_entry()
            if entry != self.cron_line(previous):
                fail(UNSAFE, 'refused', 'cron')
        if fresh:
            os.mkdir(self.path(SCHEDULE_DIR), 0o700)
        try:
            if install and not fresh and (previous['enabled'] or not package):
                fail(UNSAFE, 'refused')
            self.write_schedule(RUNNER, source_code().encode())
            self.write_schedule(CONFIG, encoded(options))
            if install:
                if package:
                    name, tool = self.manager()
                    self.package_job(name, 'install_automatic', args, self.holder(name))
            else:
                if options['enabled']:
                    self.start_cron()
                self.write_cron(self.cron_line(options), entry, table)
        except (Error, OSError, ValueError):
            for name, data in zip(names, old):
                self.write_schedule(name, data)
            if fresh:
                os.rmdir(self.path(SCHEDULE_DIR))
            raise

    def schedule_state(self):
        systemd = self.schedule_available()
        state = self.options()
        package = '' if systemd else self.cron_package()[0]
        installed = self.read_schedule(CONFIG) is not None and bool(self.read_schedule(RUNNER))
        if systemd:
            installed = installed and bool(self.read_schedule(UNIT_DIR + TIMER)) and bool(self.read_schedule(UNIT_DIR + SERVICE))
        supported = systemd or (package is not None and (not self.cron_table() or bool(self.tool('crontab'))))
        state.update(supported=supported, active=False, running=False, scheduler='systemd' if systemd else 'cron',
                     installed=installed and package == '', package=package or '')
        if installed:
            last = self.read_schedule(LAST)
            if last:
                state['last'] = json.loads(last)
        if state['enabled'] and state['installed'] and supported:
            state['active'] = self.schedule_active(state)
            if systemd:
                status = self.text([self.tool('systemctl'), 'show', '-p', 'ActiveState', '--value', SERVICE])
                state['running'] = status[1].strip() in ('activating', 'active')
            else:
                try:
                    with self.guard_schedule():
                        pass
                except Error:
                    state['running'] = True
        return state

    def schedule_active(self, options):
        if self.schedule_available():
            return all(self.timer_status())
        return self.cron_running() and self.cron_entry()[0] == self.cron_line(options)

    def security_suite(self):
        osinfo = self.release()
        codename = osinfo.get('UBUNTU_CODENAME') or osinfo.get('VERSION_CODENAME', '')
        if not re.fullmatch('[a-z][a-z0-9-]{1,39}', codename):
            return None
        if osinfo.get('ID') in ('debian','raspbian','proxmox'):
            return ('Debian', 'Debian-Security', codename + '-security')
        if osinfo.get('ID') == 'ubuntu' or osinfo.get('UBUNTU_CODENAME'):
            return ('Ubuntu', 'Ubuntu', codename + '-security')

    def job_commands(self, name, tool):
        commands = super().job_commands(name, tool)
        if name == 'apt' and self.security_suite():
            commands['security'] = [self.trusted(sys.executable), '-I', self.path(SECURITY_RUNNER), '--security']
        return commands

    def apt_periodic_command(self, arguments):
        if arguments[-2:] == [self.path(SECURITY_RUNNER), '--security']:
            self.job_folder(True)
            self.write_schedule(SECURITY_RUNNER, source_code().encode())
        return super().apt_periodic_command(arguments)

    def security_run(self):
        name, tool = self.manager()
        suite = self.security_suite()
        if name != 'apt' or not suite:
            fail(UNSAFE, 'refused')
        commands = self.all_commands(name, tool)
        self.execute_update(commands['check'] + ['-o','APT::Update::Error-Mode=any'])
        return self.security_updates(tool, suite, commands['install'])

    def security_updates(self, tool, suite, install):
        _, targets = self.working([tool, 'indextargets', 'Created-By: Packages'], timeout=60)
        lists = self.path('var/lib/apt/lists')
        with tempfile.TemporaryDirectory(dir=self.job_folder(True)) as folder:
            os.mkdir(os.path.join(folder, 'partial'))
            for block in targets.split('\n\n'):
                data = dict(line.split(': ', 1) for line in block.splitlines() if ': ' in line)
                if (data.get('Trusted') != 'yes' or data.get('Origin') != suite[0] or data.get('Label') != suite[1]
                        or data.get('Suite' if suite[0] == 'Ubuntu' else 'Codename') != suite[2]):
                    continue
                path = data.get('Filename', '')
                base = os.path.basename(path)
                if os.path.dirname(path) != lists or '_dists_' not in base or not re.fullmatch(
                        r'.+_dists_[a-z0-9-]+_[a-z0-9.-]+_binary-[a-z0-9-]+_Packages(?:\.[a-z0-9]+)?', base):
                    fail(UNSAFE, 'refused')
                release = base.split('_dists_')[1].split('_')[0]
                meta = base.split('_dists_')[0] + '_dists_' + release + '_InRelease'
                for name in (base, meta):
                    source = os.path.join(lists, name)
                    info = os.lstat(source)
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o022:
                        fail(UNSAFE, 'refused')
                    target = os.path.join(folder, name)
                    if not os.path.lexists(target):
                        os.symlink(source, target)
            if len(os.listdir(folder)) <= 1:
                fail(UNSAFE, 'refused')
            opts = ['-o', 'Dir::State::lists=' + folder, '-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=', '--no-remove']
            cmd = [tool] + opts + install[1:]
            _, preview = self.working([tool, '-s'] + cmd[1:], timeout=60)
            upgrades = [line for line in preview.splitlines() if line.startswith('Inst ')]
            if not upgrades:
                return False
            if any(not re.search(r'(?:Debian-Security:[^ /]+/[a-z0-9-]+-security|Ubuntu:[^ /]+/' + suite[2] + r')(?=[ ,])', line) for line in upgrades):
                fail(UNSAFE, 'refused')
            self.execute_update(cmd)
            return True

    def updates_state(self, request=None):
        auto = self.schedule_state()
        if auto['running']:
            name, tool = self.manager()
            state = self.sealed(dict(ok=True, topic='updates', manager=name, system=printable(self.release().get('PRETTY_NAME', ''), 120),
                                     can_security='security' in self.job_commands(name, tool), can_check=True,
                                     packages=[], count=0, security=-1, reboot=False), name, 'automatic')
        else:
            state = super().updates_state(request)
        auto['can_security'] = state['can_security']
        state['automatic'] = auto
        try:
            state['release'] = ReleaseUpgrade(self.root,self.owner).plan()
        except (OSError,ValueError):
            state['release'] = {'kind':'manual'}
        return self.sealed(state, state['snapshot'], auto, state['release'])

    def configure(self, options, install=False):
        if not self.schedule_available():
            return self.configure_cron(options, install)
        for folder in ('etc', 'etc/systemd', UNIT_DIR):
            self.directory(folder)
        previous = self.options()
        names = [CONFIG, RUNNER, UNIT_DIR + SERVICE, UNIT_DIR + TIMER]
        old = [self.read_schedule(name) for name in names]
        fresh = old[0] is None
        if fresh != install:
            fail(UNSAFE, 'refused')
        if fresh:
            if any(item is not None for item in old) or any(self.timer_status()):
                fail(UNSAFE, 'refused')
            for unit in (SERVICE, TIMER):
                if any(os.path.lexists(self.path(path + unit)) for path in ('usr/lib/systemd/system/', 'lib/systemd/system/', 'run/systemd/system/')):
                    fail(UNSAFE, 'refused', unit)
        elif old[2] != self.service_data() or old[3] != timer_data(previous):
            fail(UNSAFE, 'refused')
        prior = (False, False) if fresh else self.timer_status()
        if fresh:
            os.mkdir(self.path(SCHEDULE_DIR), 0o700)
        try:
            if prior[1]:
                self.ctl('stop', TIMER)
            if fresh or options['enabled']:
                for name, data in zip(names, (encoded(options), source_code().encode(), self.service_data(), timer_data(options))):
                    self.write_schedule(name, data)
                self.ctl('daemon-reload')
                if options['enabled']:
                    self.ctl('enable', '--now', TIMER)
            else:
                self.ctl('disable', '--now', TIMER)
                self.write_schedule(CONFIG, encoded(options))
            if self.timer_status() != (options['enabled'], options['enabled']):
                fail(UNSAFE, 'refused')
        except (Error, OSError, ValueError):
            for args in [('stop', TIMER), ('disable', TIMER)]:
                with contextlib.suppress(Error, OSError):
                    self.ctl(*args)
            for name, data in zip(names, old):
                self.write_schedule(name, data)
            if fresh:
                os.rmdir(self.path(SCHEDULE_DIR))
            self.ctl('daemon-reload')
            if prior[0]:
                self.ctl('enable', TIMER)
            if prior[1]:
                self.ctl('start', TIMER)
            raise

    def updates_apply(self, action, before):
        with self.guard_schedule():
            auto = before['automatic']
            if auto['running'] or self.options() != {k: auto[k] for k in DEFAULTS}:
                fail(BUSY, 'refused')
            if action['kind'] in ('automatic', 'install_automatic'):
                if not auto['supported'] or (self.job() or {}).get('running'):
                    fail(UNSAFE, 'refused')
                if action['kind'] == 'install_automatic':
                    if len(action) != 1 or auto['installed'] or auto['enabled']:
                        fail(INVALID, 'refused')
                    return self.configure(dict(DEFAULTS), True)
                if not auto['installed']:
                    fail(INVALID, 'refused')
                options = schedule_options({k: v for k, v in action.items() if k != 'kind'})
                if not options['enabled']:
                    options = dict(self.options(), enabled=False)
                elif options['security'] and not auto['can_security']:
                    fail(INVALID, 'refused')
                return self.configure(options)
            if action['kind'] in ('install', 'security') and auto['enabled']:
                fail('Turn off automatic updates to install updates manually.', 'blocked')
            return super().updates_apply(action, before)

    def execute_update(self, args):
        env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/root', LC_ALL='C',
                   DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='a')
        previous = os.umask(0o022)
        try:
            code = subprocess.call(args, env=env, stdin=subprocess.DEVNULL)
        finally:
            os.umask(previous)
        if code != 0:
            fail('The package manager reported a problem; nothing was changed.', 'refused')

    def automatic_run(self):
        with self.guard_schedule():
            options = self.options()
            if not options['enabled'] or not self.schedule_active(options):
                return
            result = dict(ok=False)
            try:
                with self.guard_schedule('package-start'):
                    name, tool = self.manager()
                    if (self.job() or {}).get('running') or self.manager_busy(name):
                        fail(BUSY, 'refused')
                    for folder in ('var', 'usr', ''):
                        space = os.statvfs(self.path(folder))
                        if not space.f_flag & os.ST_RDONLY and space.f_bavail * space.f_frsize < 256 * 1024 * 1024:
                            fail(UNSAFE, 'refused')
                    commands = self.job_commands(name, tool)
                    kind = 'security' if options['security'] else 'install'
                    suite = self.security_suite() if name == 'apt' and options['security'] else None
                    if not suite and kind not in commands:
                        fail(UNSAFE, 'refused')
                    if suite:
                        needed = self.security_run()
                    else:
                        if 'check' in commands:
                            self.execute_update(commands['check'])
                        pending, security = self.pending(name, tool)
                        needed = security > 0 if options['security'] and security >= 0 else bool(pending)
                        if needed or 'check' not in commands:
                            self.execute_update(self.job_commands(name, tool)[kind])
                    if (needed and options['reboot'] and self.reboot_needed(name, tool)
                            and not os.path.exists(self.path('run/systemd/shutdown/scheduled'))
                            and self.options() == options and self.schedule_active(options)):
                        if self.schedule_available():
                            self.ctl('--no-block', 'reboot')
                        else:
                            self.changed(self.reboot_commands()[0])
                    result['ok'] = True
            finally:
                result['timestamp'] = int(time.time())
                result['time'] = time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(result['timestamp']))
                self.write_schedule(LAST, encoded(result))

System = UpdateSystem
if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] in ('--automatic', '--security') and os.geteuid() == 0:
        os.umask(0o077)
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
        if sys.argv[1] == '--automatic':
            UpdateSystem({}).automatic_run()
        else:
            UpdateSystem({}).security_run()
    else:
        main()
