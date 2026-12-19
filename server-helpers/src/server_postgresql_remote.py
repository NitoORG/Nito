import fcntl
import hmac
import shutil
import tempfile
import glob
import xml.etree.ElementTree as ET
import zlib

JOB_DIRECTORY = 'run/nito-postgresql'
PG_VERSION = re.compile(r'(?:[0-9]+:)?(\d{1,2})\.[0-9][A-Za-z0-9.+_~:-]{0,80}\Z')
PG_FAMILIES = {'apt': {'debian', 'raspbian', 'ubuntu', 'proxmox'}, 'dnf': {'fedora', 'rhel', 'centos', 'rocky', 'almalinux', 'cloudlinux', 'ol', 'amzn'},
               'zypper': {'suse', 'opensuse', 'opensuse-leap', 'opensuse-tumbleweed', 'sles', 'sled'}, 'pacman': {'arch', 'manjaro'},
               'apk': {'alpine'}, 'emerge': {'gentoo'}, 'xbps': {'void'}}
PG_BINARIES = ('usr/bin/postgres', 'usr/local/pgsql/bin/postgres', 'usr/lib/postgresql/*/bin/postgres',
               'usr/pgsql-*/bin/postgres', 'usr/lib/postgresql*/bin/postgres', 'usr/lib64/postgresql*/bin/postgres',
               'usr/libexec/postgresql*/postgres', 'usr/libexec/postgresql*/bin/postgres')
PG_DATA = ('var/lib/postgres/data', 'var/lib/pgsql/data', 'var/lib/pgsql/*/data', 'var/lib/postgresql/*/*/PG_VERSION', 'var/lib/postgresql/*/main',
           'var/lib/postgresql/*/PG_VERSION', 'var/lib/postgres/*/PG_VERSION', 'var/lib/pgsql/PG_VERSION', 'var/lib/postgresql/data*', 'var/lib/postgresql/*/data*', 'etc/postgresql/*/*/postgresql.conf')

class PgPackages(System):
    def binaries(self):
        versions, present = set(), False
        for path in sorted({p for pattern in PG_BINARIES for p in glob.glob(self.path(pattern))}):
            present = True
            try:
                tool = self.trusted(path)
                if tool:
                    code, out, _ = self.text([tool, '--version'])
                    match = re.match(r'^postgres \(PostgreSQL\) (\d+)\b', out)
                    if code == 0 and match:
                        versions.add(int(match.group(1)))
            except (OSError, Error):
                pass
        return versions, present

    def installed(self):
        versions, present = self.binaries()
        if versions:
            return 'ready' if max(versions) >= min(PG_MAJORS) else 'older'
        if present:
            return 'unknown'
        for path in glob.glob(self.path('proc/[0-9]*/comm')):
            try:
                with open(path, 'rb') as f:
                    if f.read(20).strip() not in (b'postgres', b'postmaster'):
                        continue
                try:
                    binary = os.readlink(os.path.join(os.path.dirname(path), 'exe'))
                    if os.path.basename(binary) in ('postgres', 'postmaster'):
                        code, out, _ = self.text([self.trusted(binary), '--version'])
                        match = re.match(r'^postgres \(PostgreSQL\) (\d+)\b', out)
                        if not code and match:
                            return 'ready' if int(match.group(1)) >= min(PG_MAJORS) else 'older'
                except (OSError, Error):
                    pass
                return 'unknown'
            except OSError:
                pass
        for pattern in PG_DATA:
            for path in glob.glob(self.path(pattern)):
                try:
                    if not os.path.isdir(path) or os.listdir(path):
                        return 'data'
                except OSError:
                    return 'data'
        return ''

    def candidate(self):
        release = self.release()
        family = set((release.get('ID', '') + ' ' + release.get('ID_LIKE', '')).lower().split())
        if not family or self.image_system():
            return None
        manager, tool = self.manager()
        key = 'dnf' if manager in ('dnf', 'yum', 'microdnf') else manager
        systemd = os.path.isdir(self.path('run/systemd/system')) and self.tool('systemctl')
        openrc = self.tool('rc-service')
        runit = key == 'xbps' and self.tool('sv') and self.runit_directory()
        if not (key == 'apt' or (key == 'xbps' and runit) or
                (key in ('dnf', 'zypper', 'pacman', 'emerge') and systemd) or
                (key in ('apk', 'emerge') and openrc)):
            return None
        if not family.intersection(PG_FAMILIES.get(key, set())):
            return None
        parsed = []
        names = []
        if key == 'apt':
            names = ['postgresql-%d' % v for v in PG_MAJORS]
            query = self.tool('apt-cache')
            if query:
                code, output, _ = self.text([query, 'policy'] + names)
                if code: return None
                for name, version in re.findall(r'(?m)^([^:\s]+)(?::[a-z0-9-]+)?:[ \t]*\n(?:[ \t]+.*\n)*?[ \t]+Candidate:[ \t]+(\S+)', output):
                    parsed.append((name, version))
        elif key == 'dnf':
            names = ['postgresql%d-server' % v for v in PG_MAJORS] + ['postgresql-server']
            if manager == 'microdnf':
                code, output, _ = self.text([tool, 'repoquery', '--qf', '%{name} %{version}-%{release}'] + names, 45)
            else:
                code, output, _ = self.text([tool, '-q', 'list', '--available'] + names, 30)
                if code and manager == 'dnf':
                    code, output, _ = self.text([tool, '-q', 'repoquery', '--available', '--queryformat', '%{name} %{version}-%{release}\n'] + names, 30)
            if code == 0:
                parsed = [(fields[0].split('.')[0], fields[1]) for fields in (line.split() for line in output.splitlines()) if len(fields) >= 2]
        elif key == 'zypper':
            names = ['postgresql%d-server' % v for v in PG_MAJORS]
            code, output, _ = self.text([tool, '--non-interactive', '--xmlout', 'search', '-s', '-x'] + names, 45)
            if code == 0:
                try:
                    parsed = [(e.get('name'), e.get('edition', '')) for e in ET.fromstring(output).iter('solvable') if e.get('kind') == 'package']
                except ET.ParseError:
                    return None
        elif key == 'pacman':
            names = ['postgresql']
            code, output, _ = self.text([tool, '-Si', 'postgresql'])
            if code == 0:
                parsed = [('postgresql', v) for v in re.findall(r'(?m)^Version\s*:\s*(\S+)', output)]
        elif key == 'apk':
            names = ['postgresql%d' % v for v in PG_MAJORS]
            code, output, _ = self.text([tool, 'policy'] + names)
            if code: return None
            current = None
            for line in output.splitlines():
                if line and not line[0].isspace():
                    current = line.split()[0].rstrip(':')
                elif current and line.strip().endswith(':'):
                    parsed.append((current, line.strip()[:-1]))
                    current = None
        elif key == 'emerge' and self.tool('portageq'):
            for major in PG_MAJORS:
                name = 'dev-db/postgresql:%d' % major
                names.append(name)
                code, out, _ = self.text([self.tool('portageq'), 'best_visible', '/', name])
                if code == 0 and out.strip().startswith('dev-db/postgresql-'):
                    parsed.append((name, out.strip()[len('dev-db/postgresql-'):]))
        elif key == 'xbps' and self.tool('xbps-query'):
            names = ['postgresql%d' % v for v in PG_MAJORS] + ['postgresql']
            for name in names:
                code, out, _ = self.text([self.tool('xbps-query'), '-R', '-p', 'pkgver', name])
                if code == 0 and out.strip().startswith(name + '-'):
                    parsed.append((name, out.strip()[len(name) + 1:]))
        for major in PG_MAJORS:
            for name in names:
                slot = re.search(r'postgresql[-:]?(\d+)', name)
                if slot and int(slot.group(1)) != major:
                    continue
                for package, version in parsed:
                    match = PG_VERSION.fullmatch(version) if package == name else None
                    if match and int(match.group(1)) == major and not re.search(r'(alpha|beta|devel|rc[0-9])', version, re.I):
                        if key == 'emerge':
                            code, flags, _ = self.text([tool, '--pretend', '--nodeps', '--verbose', '--color=n', '=dev-db/postgresql-' + version], 30)
                            enabled = re.search(r'\bUSE="([^"]*)"', flags)
                            if code or not enabled or 'server' not in enabled.group(1).split():
                                continue
                        return (manager, tool, name, version, major)
        return None

    def can_refresh_apt(self):
        release = self.release()
        family = set((release.get('ID', '') + ' ' + release.get('ID_LIKE', '')).lower().split())
        if not family.intersection(PG_FAMILIES['apt']):
            return False
        if self.image_system() or self.manager()[0] != 'apt' or not self.tool('apt-cache'):
            return False
        sources = [self.path('etc/apt/sources.list')]
        for pattern in ('etc/apt/sources.list.d/*.list', 'etc/apt/sources.list.d/*.sources'):
            sources.extend(glob.glob(self.path(pattern)))
        return any(os.path.isfile(p) for p in sources)

    def inspect_pg(self, allow_refresh=True):
        state = self.installed()
        if state:
            return {'ok': True, 'status': state}
        candidate = self.candidate()
        if not candidate:
            result = {'ok': True, 'status': 'unavailable'}
            if not self.can_refresh_apt():
                return result
            code, out, _ = self.text([self.tool('apt-cache'), 'policy', 'postgresql'])
            major = re.search(r'(?m)^[ \t]+Candidate:[ \t]+(?:\d+:)?([0-9]{2})(?:\+|\.)', out)
            if not code and major:
                result['aptMajor'] = int(major[1])
            if not allow_refresh:
                return result
        if os.geteuid() and not (self.tool('sudo') or self.tool('doas')):
            fail('Root is needed for this: connect as root or with an account that may use sudo or doas.', 'no_sudo')
        if not candidate:
            result['status'] = 'refresh_offer'
            return self.sealed(result, 'postgresql-apt-update', self.release())
        manager, _, name, version, major = candidate
        return self.sealed({'ok': True, 'status': 'offer', 'package': name, 'major': major}, 'postgresql', self.release(), manager, name, version)

    def install_pg(self, snapshot):
        if self.installed():
            return 1
        manager, tool, name, version, major = self.candidate() or ('', '', '', '', 0)
        if not major or self.sealed({}, 'postgresql', self.release(), manager, name, version)['snapshot'] != snapshot:
            return 1
        arguments = {'apt': ['-y', '--no-remove', '-o', 'DPkg::Lock::Timeout=600', '-o', 'Dpkg::Options::=--force-confold', 'install', name + '=' + version],
                     'dnf': ['-y', 'install', name + '-' + version], 'yum': ['-y', 'install', name + '-' + version],
                     'microdnf': ['-y', 'install', name + '-' + version], 'zypper': ['--non-interactive', 'install', name + '=' + version],
                     'pacman': ['-S', '--needed', '--noconfirm', name + '=' + version], 'apk': ['add', name + '=' + version],
                     'xbps': ['-y', name + '-' + version], 'emerge': ['--oneshot', '=dev-db/postgresql-' + version]}
        if subprocess.call([tool] + arguments[manager], stdin=subprocess.DEVNULL) != 0 or major not in self.binaries()[0]:
            return 1
        return self.start_pg(manager, name, major)

    def runit_directory(self):
        root = os.path.realpath(self.root)
        folder = os.path.realpath(self.path('var/service'))
        if os.path.commonpath((root, folder)) != root or not os.path.isdir(folder):
            return None
        current = folder
        while current != root:
            info = os.stat(current, follow_symlinks=False)
            if info.st_uid != self.owner or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
                return None
            current = os.path.dirname(current)
        return folder

    def start_pg(self, manager, name, major):
        systemd = self.tool('systemctl') if os.path.isdir(self.path('run/systemd/system')) else None
        rc = self.tool('rc-service')
        unit = 'postgresql'
        if manager in ('dnf', 'yum', 'microdnf'):
            versioned = name != 'postgresql-server'
            unit = 'postgresql-%d' % major if versioned else 'postgresql'
            helper = self.tool(unit + '-setup')
            if versioned and not helper:
                path = self.path('usr/pgsql-%d/bin/postgresql-%d-setup' % (major, major))
                helper = self.trusted(path) if os.path.exists(path) else None
            data = self.path('var/lib/pgsql/%d/data' % major if versioned else 'var/lib/pgsql/data')
            if not os.path.isfile(os.path.join(data, 'PG_VERSION')):
                if not helper or (os.path.lexists(data) and (os.path.islink(data) or os.listdir(data))):
                    return 1
                if subprocess.call([helper, 'initdb' if versioned else '--initdb']) != 0:
                    return 1
        elif manager == 'pacman':
            data = self.path('var/lib/postgres/data')
            if not os.path.isfile(os.path.join(data, 'PG_VERSION')):
                if os.path.lexists(data) and (os.path.islink(data) or os.listdir(data)):
                    return 1
                if subprocess.call([self.need('runuser'), '-u', 'postgres', '--', self.need('initdb'), '-D', data,
                                    '--encoding=UTF8', '--auth-local=peer', '--auth-host=scram-sha-256']) != 0:
                    return 1
        elif manager == 'apt':
            clusters = self.need('pg_lsclusters')
            code, out, _ = self.text([clusters, '--no-header'])
            if code: return 1
            entries = [line.split() for line in out.splitlines() if line.strip()]
            if not entries:
                return int(subprocess.call([self.need('pg_createcluster'), str(major), 'main', '--start',
                                            '--', '--encoding=UTF8', '--auth-local=peer', '--auth-host=scram-sha-256']) != 0)
            if any(row[0] == str(major) and len(row)>3 and row[3].startswith('online') for row in entries):
                return 0
            if not any(row[:2] == [str(major), 'main'] for row in entries): return 1
            return int(subprocess.call([self.need('pg_ctlcluster'), str(major), 'main', 'start']) != 0)
        elif manager == 'emerge':
            unit = 'postgresql-%d' % major
            if not glob.glob(self.path('var/lib/postgresql/%d/data/PG_VERSION' % major)):
                if subprocess.call([self.need('emerge'), '--config', 'dev-db/postgresql:%d' % major], stdin=subprocess.DEVNULL) != 0:
                    return 1
        elif manager == 'xbps':
            directory = self.runit_directory()
            if not directory: return 1
            for service in dict.fromkeys((name, 'postgresql')):
                available = self.path('etc/sv/' + service)
                enabled = os.path.join(directory, service)
                script = os.path.join(available, 'run')
                if not os.path.isfile(script) or not self.trusted(script):
                    continue
                if not os.path.lexists(enabled):
                    os.symlink(available, enabled)
                if os.path.realpath(enabled) != os.path.realpath(available):
                    return 1
                self.runit_wait(enabled)
                return int(subprocess.call([self.need('sv'), '-w', '30', 'up', enabled]) != 0)
            return 1
        if manager == 'apk':
            data = self.path('var/lib/postgresql/%d/data' % major)
            if os.path.lexists(data) and (os.path.islink(data) or os.listdir(data)):
                return 1
            if not rc:
                return 1
            self.as_postgres([self.need('initdb'), '-D', data, '--encoding=UTF8', '--data-checksums',
                              '--auth-local=peer', '--auth-host=scram-sha-256'])
            mask = {'umask': 0o022} if sys.version_info >= (3, 9) else {'preexec_fn': lambda: os.umask(0o022)}
            if subprocess.call([rc, unit, 'start'], **mask) != 0:
                return 1
            return int(subprocess.call([rc, unit, 'status']) != 0)
        if systemd:
            return int(subprocess.call([systemd, 'start', unit + '.service']) != 0 or
                       subprocess.call([systemd, 'is-active', '--quiet', unit + '.service']) != 0)
        if rc:
            return int(subprocess.call([rc, unit, 'start']) != 0 or subprocess.call([rc, unit, 'status']) != 0)
        return 1

    def pg_client(self, name):
        client = self.tool(name)
        if not client:
            candidates = (path for pattern in PG_BINARIES
                          for path in sorted(glob.glob(self.path(os.path.join(os.path.dirname(pattern), name)))))
            client = next((self.trusted(path) for path in candidates), None)
        return client

    def admin(self, socket, port, sql, database='postgres', timeout=18):
        client = self.pg_client('psql')
        if not client:
            fail('The PostgreSQL login could not be prepared.')
        conninfo = "dbname='" + database.replace("\\","\\\\").replace("'","\\'") + "'"
        command = [client, '-X', '-qAtw', '-v', 'ON_ERROR_STOP=1', '-h', socket, '-p', str(port), '-U', 'postgres', '-d', conninfo]
        return self.as_postgres(command, ("SET search_path=pg_catalog;\n" + sql).encode(), timeout).decode('utf-8').strip()

    def as_postgres(self, command, data=b'', timeout=18):
        runner = self.tool('runuser')
        command = ([runner, '-u', 'postgres', '--'] + command if runner else
                   [self.need('su'), '-s', self.need('sh'), '-c', 'exec ' + ' '.join(map(shlex.quote, command)), 'postgres'])
        result = subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd='/', timeout=timeout,
                                env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/','LC_ALL':'C','PGCONNECT_TIMEOUT':'5'})
        if result.returncode or len(result.stdout) > 1024 * 1024:
            fail('The PostgreSQL login could not be prepared.')
        return result.stdout

    def pg_socket(self, port):
        owner = pwd.getpwnam('postgres').pw_uid
        for directory in ('/run/postgresql', '/var/run/postgresql', '/tmp', '/var/run/pgsql'):
            try:
                info = os.lstat(os.path.join(directory, '.s.PGSQL.%d' % port))
            except FileNotFoundError:
                continue
            if stat.S_ISSOCK(info.st_mode) and info.st_uid == owner:
                return directory
        fail('The PostgreSQL login could not be prepared.')

    def check_port(self, port):
        error = 'Nito could not block external connections to the PostgreSQL port.'
        if type(port) != int or not 1 <= port <= 65535 or not 1 <= self.port <= 65535 or port == self.port:
            fail(error)
        ss = self.tool('ss')
        if ss:
            code, rows, _ = self.text([ss,'-H','-ltnp','sport = :%d' % port])
            if code or any('postgres' not in row for row in rows.splitlines() if row.strip()):
                fail(error)

    def protect_port(self, port):
        error = 'Nito could not block external connections to the PostgreSQL port.'
        self.check_port(port)
        kind, active = self.firewall_kind()
        if kind == 'ufw':
            tool = self.need('ufw')
            spec = ['deny','in','proto','tcp','from','any','to','any','port',str(port),'comment','Nito PostgreSQL']
            if self.text([tool,'prepend'] + spec)[0]:
                fail(error)
            if active and os.path.exists('/proc/net/if_inet6'):
                code, rules, _ = self.text([tool,'status'])
                if code: fail(error)
                active = any(re.match(r'^%d/tcp\s+\(v6\)\s+DENY(?: IN)?\s+' % port,line) for line in rules.splitlines())
        elif kind == 'firewalld':
            tool = self.need('firewall-cmd') if active else self.need('firewall-offline-cmd')
            for scope in ([['--permanent'], []] if active else [[]]):
                for family in ('ipv4','ipv6'):
                    rule = [family,'filter','INPUT','0','!','-i','lo','-p','tcp','--dport',str(port),'-j','DROP']
                    args = [tool] + scope + ['--direct']
                    if self.text(args + ['--query-rule'] + rule)[0] and self.text(args + ['--add-rule'] + rule)[0]:
                        fail(error)
        if kind in ('ufw','firewalld') and active:
            return
        nft = self.tool('nft')
        configs = ('/etc/nftables.conf','/etc/nftables/rules-save','/etc/sysconfig/nftables.conf','/etc/nftables.nft')
        nft_config = next((path for path in configs if os.path.isfile(path)),None)
        ipv4_files=('/etc/iptables/rules.v4','/etc/sysconfig/iptables','/etc/iptables/iptables.rules')
        ipv6_files=('/etc/iptables/rules.v6','/etc/sysconfig/ip6tables','/etc/iptables/ip6tables.rules')
        legacy_config=any(os.path.isfile(path) for path in ipv4_files)
        if kind=='none' and not nft_config and not legacy_config:
            return
        frontend = kind in ('ufw','firewalld')
        if nft and (frontend or kind=='nftables' or (nft_config and not legacy_config)):
            table = 'nito_pg_%d' % port
            fragment = ('add table inet %s\nadd chain inet %s ingress { type filter hook input priority -20; policy accept; }\n'
                        'flush chain inet %s ingress\nadd rule inet %s ingress iifname != "lo" tcp dport %d drop comment "Nito PostgreSQL"\n') % (table,table,table,table,port)
            code, out, _ = self.text([nft,'list','table','inet',table])
            if code == 0 and ('comment "Nito PostgreSQL"' not in out or 'chain ingress' not in out):
                fail(error)
            if subprocess.run([nft,'-c','-f','-'],input=fragment.encode(),stdout=subprocess.PIPE, stderr=subprocess.PIPE,timeout=8).returncode:
                fail(error)
            if kind not in ('ufw','firewalld'):
                config = nft_config
                if not config:
                    fail(error)
                self.save_firewall_fragment(config, fragment.encode())
            if subprocess.run([nft,'-f','-'], input=fragment.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,timeout=8).returncode:
                fail(error)
        elif kind == 'iptables' or self.tool('iptables'):
            for binary, files in [('iptables',ipv4_files),('ip6tables',ipv6_files)]:
                tool = self.tool(binary)
                if not tool:
                    if binary == 'ip6tables' and not os.path.exists('/proc/net/if_inet6'): continue
                    fail(error)
                rule = ['!','-i','lo','-p','tcp','--dport',str(port),'-j','DROP']
                if kind not in ('ufw','firewalld'):
                    config = next((p for p in files if os.path.isfile(p)), None)
                    if not config: fail(error)
                    self.save_firewall_fragment(config, ('-A INPUT '+' '.join(rule)+'\n').encode(), True)
                code, rows, _ = self.text([tool,'-w','3','-S','INPUT'])
                first = next((s for s in rows.splitlines() if s.startswith('-A INPUT ')), '')
                if code: fail(error)
                if shlex.split(first.replace(' -m tcp ', ' ')) != ['-A','INPUT'] + rule:
                    if self.text([tool,'-w','3','-I','INPUT','1'] + rule)[0]: fail(error)
        else:
            fail(error)

    def save_firewall_fragment(self, path, rule, iptables=False):
        error = 'Nito could not block external connections to the PostgreSQL port.'
        directory = os.path.dirname(path)
        parent = directory
        while parent != '/':
            meta = os.lstat(parent)
            if not stat.S_ISDIR(meta.st_mode) or meta.st_uid or meta.st_mode & 0o022: fail(error)
            parent = os.path.dirname(parent)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as current:
            fcntl.flock(current,fcntl.LOCK_EX)
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_uid or meta.st_mode & 0o022 or meta.st_size>2*1024*1024: fail(error)
            original = current.read()
            if iptables:
                match = re.search(rb'(?m)^\*filter\r?\n(?::[^\n]*\n)*',original)
                if not match: fail(error)
                pos=match.end()
                if original[pos:].startswith(rule): return
                data=original[:pos]+rule+original[pos:]
            else:
                if rule in original: return
                data=original.rstrip(b'\n')+b'\n'+rule
            with tempfile.NamedTemporaryFile(dir=directory,delete=False) as target:
                try:
                    target.write(data); target.flush()
                    os.fchown(target.fileno(),meta.st_uid,meta.st_gid)
                    shutil.copystat(path,target.name,follow_symlinks=False)
                    os.fsync(target.fileno())
                    if not os.path.samestat(meta,os.lstat(path)) or os.fstat(fd).st_mtime_ns!=meta.st_mtime_ns: fail(error)
                    os.replace(target.name,path)
                    parent_fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
                    try: os.fsync(parent_fd)
                    finally: os.close(parent_fd)
                finally:
                    if os.path.lexists(target.name): os.unlink(target.name)

    def reset_inventory(self, socket, port):
        query = """
WITH databases AS (
 SELECT oid,datname,datistemplate,datallowconn,
        oid < 16384 OR datname IN ('postgres','template0','template1') AS protected
 FROM pg_database
), roles AS (
 SELECT oid,rolname FROM pg_roles WHERE oid >= 16384 AND rolname !~ '^pg_' AND rolname <> current_user
)
SELECT json_build_object(
 'cluster',(SELECT system_identifier::text FROM pg_control_system()),
 'started',pg_postmaster_start_time(), 'version',current_setting('server_version_num')::integer,
 'port',current_setting('port')::integer, 'recovery',pg_is_in_recovery(),
 'databases',(SELECT coalesce(json_agg(json_build_array(oid::bigint,datname,datistemplate) ORDER BY oid),'[]') FROM databases WHERE NOT protected),
 'roles',(SELECT coalesce(json_agg(json_build_array(oid::bigint,rolname) ORDER BY oid),'[]') FROM roles),
 'system',(SELECT json_agg(json_build_array(oid::bigint,datname,datallowconn) ORDER BY oid) FROM databases WHERE protected),
 'blocked', EXISTS(SELECT FROM pg_prepared_xacts p JOIN databases d ON d.datname=p.database WHERE NOT d.protected)
 OR EXISTS(SELECT FROM pg_replication_slots s JOIN databases d ON d.oid=s.datoid WHERE NOT d.protected AND s.active)
 OR EXISTS(SELECT FROM pg_subscription s JOIN databases d ON d.oid=s.subdbid WHERE NOT d.protected)
 OR EXISTS(SELECT FROM pg_shdepend s JOIN roles r ON r.oid=s.refobjid JOIN databases d ON d.oid=s.dbid
           WHERE s.refclassid='pg_authid'::regclass AND d.protected AND (NOT d.datallowconn OR s.deptype='r')));
"""
        state = json.loads(self.admin(socket, port, query))
        if state['port'] != port or state['version']//10000 not in PG_MAJORS or state['recovery'] or state['blocked']:
            fail('PostgreSQL cannot reset this instance safely. Check prepared transactions, replication and role dependencies.')
        return state

    def reset_step(self, socket, port, state):
        def execute(statement, database='postgres', seconds=15):
            return self.admin(socket, port, "SET lock_timeout='6s'; SET statement_timeout='%ds';\n" % seconds + statement, database, seconds + 5)
        if state['databases']:
            oid, name, template = state['databases'][0]
            target = (" FROM pg_database WHERE oid=%d AND oid>=16384 AND encode(convert_to(datname::text,'UTF8'),'hex')='%s' AND datname NOT IN "
                      "('postgres','template0','template1')" % (int(oid),name.encode().hex()))
            def database(statement):
                execute("SELECT format('" + statement + "',datname)" + target + "\n\\gexec\n", seconds=60)
            if template:
                database('ALTER DATABASE %I IS_TEMPLATE false')
            try:
                database('DROP DATABASE %I WITH (FORCE)')
            except (OSError, Error, subprocess.SubprocessError):
                if template:
                    database('ALTER DATABASE %I IS_TEMPLATE true')
                raise
            del state['databases'][0]
        elif state['roles']:
            batch = state['roles'][:32]
            ids = ','.join(str(int(row[0])) for row in batch)
            identity = ','.join("(%d,'%s')" % (int(oid),name.encode().hex()) for oid,name in batch)
            roles = (" FROM pg_roles WHERE (oid,encode(convert_to(rolname::text,'UTF8'),'hex')) IN (" + identity
                     + ") AND oid>=16384 AND rolname !~ '^pg_' AND rolname<>current_user")
            names = "string_agg(format('%I',rolname),', ' ORDER BY oid)"
            def command(prefix, suffix=''):
                return "SELECT '" + prefix + "' || " + names + " || '" + suffix + "'" + roles + "\n\\gexec\n"
            deps = execute("SELECT DISTINCT dbid FROM pg_shdepend WHERE refclassid='pg_authid'::regclass AND refobjid IN (" + ids + ")")
            dependencies = set(deps.splitlines())
            cleanup = 'BEGIN;\n' + command('REASSIGN OWNED BY ', ' TO CURRENT_USER') + command('DROP OWNED BY ', ' RESTRICT') + 'COMMIT;\n'
            for oid, db, connectable in state['system']:
                if db == 'postgres' or str(oid) in dependencies:
                    if not connectable: fail('The PostgreSQL reset stopped. Review the remaining databases and roles before trying again.')
                    execute(cleanup,db)
            execute(command('DROP ROLE '))
            del state['roles'][:len(batch)]

    def reset(self, q, folder):
        port = q.get('port')
        if type(port) != int or not 1 <= port <= 65535 or not self.session:
            fail('The server management request is invalid.')
        preview = q['op'] == 'resetPreview'
        marker = os.path.join(folder, 'reset-%d' % port)
        socket = self.pg_socket(port)
        state = self.reset_inventory(socket, port)
        def stamp(plan):
            return hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        if not preview:
            ticket = q.get('ticket')
            if not isinstance(ticket,str) or not re.fullmatch('[a-f0-9]{32}',ticket) or not os.path.isfile(marker):
                fail('The data changed. Reload before saving.')
            with open(marker) as f:
                saved = json.load(f)
            if (not hmac.compare_digest(ticket,saved['ticket']) or self.session != saved['session'] or
                    time.monotonic() > saved['until'] or stamp(state) != saved['stamp']):
                fail('The data changed. Reload before saving.')
            os.unlink(marker)
            try:
                self.reset_step(socket,port,state)
                if self.reset_inventory(socket,port) != state:
                    fail('The data changed. Reload before saving.')
            except (OSError, ValueError, Error, subprocess.SubprocessError):
                fail('The PostgreSQL reset stopped. Review the remaining databases and roles before trying again.')
            if not state['databases'] and not state['roles']:
                return {'ok':True,'status':'resetDone'}
        receipt = {'session':self.session,'stamp':stamp(state),'ticket':secrets.token_hex(16),'until':time.monotonic()+600}
        with tempfile.NamedTemporaryFile(mode='w', dir=folder, delete=False) as pending:
            try:
                json.dump(receipt,pending)
                pending.flush()
                os.replace(pending.name,marker)
            finally:
                if os.path.exists(pending.name): os.unlink(pending.name)
        reply = {'ok':True,'status':'resetReview' if preview else 'resetting','ticket':receipt['ticket']}
        if preview:
            for key in ('databases','roles'):
                reply[key] = [row[1] for row in state[key]]
        return reply

    def ssh_reload(self, ssh, runtime):
        pid = runtime.daemon['process']['pid']
        peer = runtime.login['connection']
        sockets = ssh.owned_listeners(pid, peer)
        if not sockets:
            return None
        if not sockets & ssh.owned_listeners(1, peer):
            return runtime.reload
        ctl = self.need('systemctl')
        for unit in ('ssh.service', 'sshd.service'):
            code, value, _ = self.text([ctl, 'show', '-p', 'MainPID', '--value', unit], 4)
            if not code and value.strip() == str(pid):
                def reload_unit():
                    runtime.daemon_check()
                    runtime.sshd(True)
                    self.working([ctl, 'reload', unit], timeout=10)
                    runtime.daemon_check()
                    if not ssh.owned_listeners(pid, peer):
                        fail('The SSH listener did not confirm a completed reload.')
                return reload_unit
        return None

    @staticmethod
    def ssh_library():
        import types
        ssh = types.ModuleType('nito_pg_ssh')
        exec(compile(zlib.decompress(base64.b64decode(_pg_ssh)), '<nito-pg-ssh>', 'exec'), ssh.__dict__)
        return ssh

    def ssh_forwarding(self, port, valkey=False):
        ssh = self.ssh_library()
        try:
            account = pwd.getpwuid(self.login['uid'])
            if (account.pw_name != self.login['user'] or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*\$?', account.pw_name)
                    or not self.client or not 1 <= self.port <= 65535):
                return
            peer = dict(client=str(self.client), server=str(ipaddress.ip_address(self.login['server'])), server_port=self.port)
            runtime = ssh.Runtime(dict(uid=account.pw_uid, gid=account.pw_gid, user=account.pw_name,
                                       home=account.pw_dir, connection=peer))
            return self.check_forwarding(ssh, runtime, port, valkey)
        except (ssh.Error, Error, OSError, ValueError, KeyError, subprocess.SubprocessError):
            return

    def check_forwarding(self, ssh, runtime, port, valkey=False):
        path = runtime.daemon['config']
        if path != self.path('etc/ssh/sshd_config'):
            return
        settings = runtime.sshd()
        mode = settings.get('allowtcpforwarding')
        destination = '127.0.0.1:%d' % port
        allowed = settings.get('permitopen', '')
        if (settings.get('disableforwarding') != 'no' or settings.get('forcecommand') != 'none'
                or settings.get('chrootdirectory') != 'none'):
            return
        targets = allowed.split()
        extend = (mode in ('local', 'yes') and 0 < len(targets) < 64 and destination not in targets
                  and all(re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', item) and int(item.split(':')[1]) <= 65535
                          for item in targets))
        if not extend and (mode not in ('no', 'remote') or allowed not in ('any', destination)):
            return
        if valkey:
            if port != self.valkey_port or self.valkey_probe() != 'ready' or not self.valkey_local():
                return
        else:
            ready = self.pg_client('pg_isready')
            if not ready or self.text([ready, '-q', '-h', '127.0.0.1', '-p', str(port), '-t', '3'], 5)[0]:
                return
        lock = runtime.publication_lock(timeout=3)
        try:
            runtime.active_transactions()
            reload_ssh = self.ssh_reload(ssh, runtime)
            if not reload_ssh:
                return
            graph = ssh.config_graph(path, self.owner)
            original = graph['files'][path]
            runtime.sshd(True)
            if runtime.sshd() != settings:
                return
            forwarding = mode if extend else ('local' if mode == 'no' else 'yes')
            if extend:
                destination = allowed + ' ' + destination
            expected = dict(settings, allowtcpforwarding=forwarding, permitopen=destination)
            block = ('\nMatch User %s\n    AllowTcpForwarding %s\n    PermitOpen %s\n'
                     % (runtime.login['user'], forwarding, destination))
            content = original['content']
            position = len(content)
            for setting in ('yes\n', 'no\n    KbdInteractiveAuthentication no\n'):
                if runtime.without(content, setting) != content:
                    position = content.rfind('\nMatch User ' + runtime.login['user'] + '\n    PasswordAuthentication ')
                    break
            previous = block.replace(destination, allowed) if extend else ''
            if previous and content.count(previous) == 1:
                content = content.replace(previous, block, 1)
            else:
                content = content[:position] + block + content[position:]
            if runtime.candidate(original, content) != expected:
                return
            self.write_forwarding(ssh, runtime, graph, content, expected, reload_ssh)
            return True
        finally:
            os.close(lock)

    def write_forwarding(self, ssh, runtime, graph, content, expected, reload_ssh):
        path = runtime.daemon['config']
        original = graph['files'][path]
        entry = {'before': original, 'expected': original}
        state = {'graph': graph, 'files': {path: entry}, 'created': []}
        runtime.verify_graph(state)
        with tempfile.TemporaryDirectory(prefix='ssh-', dir=self.job_folder(True)) as journal:
            try:
                runtime.publish(journal, state, path, content)
                runtime.verify_graph(state)
                if runtime.sshd() != expected:
                    fail('The SSH configuration failed validation.')
                reload_ssh()
            except Exception:
                after = ssh.read_file(path, self.owner, ssh.MAX_CONFIG)
                pending = state.get('pending', {}).get('after')
                if pending and ssh.same_file(pending, after, True):
                    entry['expected'] = after
                if entry['expected'] is not original and ssh.same_file(entry['expected'], after):
                    runtime.publish(journal, state, path, original['content'])
                    reload_ssh()
                raise

    def provision(self, q):
        role, secret, port = q.get('user'), q.get('password'), q.get('port')
        if (not isinstance(role,str) or not re.fullmatch('nito_[a-f0-9]{16}',role) or not isinstance(secret,str)
                or not re.fullmatch('[A-Za-z0-9]{14}',secret) or type(port)!=int or not 1<=port<=65535):
            fail('The server management request is invalid.')
        socket = self.pg_socket(port)
        sql = lambda statement: self.admin(socket,port,statement)
        version = int(sql('SHOW server_version_num'))
        if version//10000 not in PG_MAJORS: fail('The PostgreSQL login could not be prepared.')
        self.protect_port(port)
        stored = sql("SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname='%s'" % role)
        iterations,salt = 32768,os.urandom(16)
        if stored:
            match = re.fullmatch(r'SCRAM-SHA-256\$(\d{1,7}):([A-Za-z0-9+/=]+)\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+',stored)
            if not match or not 4096<=int(match[1])<=1000000: fail('The PostgreSQL login could not be prepared.')
            iterations,salt = int(match[1]),base64.b64decode(match[2],validate=True)
        salted = hashlib.pbkdf2_hmac('sha256',secret.encode('ascii'),salt,iterations)
        client = hmac.digest(salted,b'Client Key','sha256')
        b64 = lambda b: base64.b64encode(b).decode('ascii')
        verifier = 'SCRAM-SHA-256$%d:%s$%s:%s' % (iterations,b64(salt),b64(hashlib.sha256(client).digest()),b64(hmac.digest(salted,b'Server Key','sha256')))
        if stored:
            if not hmac.compare_digest(stored,verifier): fail('The PostgreSQL login could not be prepared.')
        else:
            sql("CREATE ROLE %s LOGIN CREATEDB CREATEROLE NOSUPERUSER NOREPLICATION NOBYPASSRLS PASSWORD '%s';" % (role,verifier))
        owner = sql("SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname='%s'" % role)
        if owner and owner!=role: fail('The PostgreSQL login could not be prepared.')
        if not owner: sql('CREATE DATABASE %s OWNER %s;' % (role,role))
        self.local_auth(sql,role)
        self.ssh_forwarding(port)
        return {'ok':True,'status':'configured','user':role,'db':role,'port':port}

    def local_auth(self, sql, role):
        error = 'The PostgreSQL login could not be prepared.'
        rows = json.loads(sql("SELECT coalesce(json_agg(r ORDER BY rule_number),'[]') FROM pg_catalog.pg_hba_file_rules r"))
        tls = sql('SHOW ssl') == 'on'
        for row in rows:
            if row.get('error'): fail(error)
            if row['type'] not in ('host','hostssl' if tls else 'hostnossl'): continue
            address=row['address']
            if address not in ('all','samehost','samenet'):
                try:
                    network=ipaddress.ip_network(address+'/'+row['netmask'],strict=False)
                    if ipaddress.ip_address('127.0.0.1') not in network: continue
                except (ValueError,TypeError):
                    if ':' in address: continue
                    fail(error)
            databases, users = set(row['database']), set(row['user_name'])
            if any(name.startswith(('/','+','@')) for name in databases|users) or databases & {'samerole','samegroup'}: fail(error)
            if not databases & {'all','sameuser',role} or not users & {'all',role}: continue
            if row.get('options'): fail(error)
            if row['auth_method'] in ('scram-sha-256','md5'): return
            if (row['auth_method'] not in ('trust','ident','peer') or row['type']!='host'
                    or databases!={'all'} or users!={'all'} or address!='127.0.0.1'): fail(error)
            break
        else:
            fail(error)
        path=sql('SHOW hba_file')
        if not os.path.isabs(path) or not path.endswith('/pg_hba.conf') or path!=row['file_name']: fail(error)
        updater = """import fcntl,os,shutil,stat,sys,tempfile
path,role,number,method=sys.argv[1:]
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,'rb') as old:
 fcntl.flock(old,fcntl.LOCK_EX)
 st=os.fstat(fd)
 if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or st.st_size>2097152:sys.exit(1)
 data=old.read()
 rule=('host all '+role+' 127.0.0.1/32 scram-sha-256\\n').encode()
 lines=data.splitlines(keepends=True)
 i=int(number)-1
 if i<0 or i>=len(lines) or lines[i].split(b'#',1)[0].split()!=[b'host',b'all',b'all',b'127.0.0.1/32',method.encode()]:sys.exit(1)
 lines.insert(i,rule)
 with tempfile.NamedTemporaryFile(dir=os.path.dirname(path),delete=False) as new:
  try:
   new.writelines(lines);new.flush();shutil.copystat(path,new.name);os.fsync(new.fileno())
   if not os.path.samestat(st,os.lstat(path)) or st.st_mtime_ns!=os.fstat(fd).st_mtime_ns:sys.exit(1)
   os.replace(new.name,path)
  finally:
   if os.path.lexists(new.name):os.unlink(new.name)
"""
        self.as_postgres([self.trusted(sys.executable),'-I','-c',updater,path,role,str(row['line_number']),row['auth_method']])
        if sql('SELECT pg_catalog.pg_reload_conf()')!='t': fail(error)

    def package_output(self, folder, request, running):
        offset, identity = request.get('logOffset',0), request.get('logId','')
        if type(offset)!=int or not 0<=offset<=1<<40 or not isinstance(identity,str) or (identity and not LOG_ID.fullmatch(identity)):
            fail('The server management request is invalid.')
        try:
            fd=os.open(os.path.join(folder,'log'),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError:
            return {}
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=self.owner: fail('The server operation could not be completed safely.')
            stamp=os.stat(os.path.join(folder,'kind'),follow_symlinks=False).st_mtime_ns
            ident='%d:%d:%d' % (info.st_dev,info.st_ino,stamp)
            start=offset if identity==ident and offset<=info.st_size else 0
            stream.seek(start)
            chunks=[]
            while stream.tell()-start<LOG_PART:
                pos=stream.tell()
                raw=stream.readline(LOG_PART)
                if not raw: break
                continuation=bool(pos and os.pread(fd,1,pos-1)!=b'\n')
                if running and not raw.endswith(b'\n') and len(raw)<LOG_PART:
                    stream.seek(pos); break
                if continuation or len(raw)==LOG_PART and not raw.endswith(b'\n'):
                    if not continuation: chunks.append('[…]\n')
                    continue
                line=output_text(raw.decode('utf-8','replace'))
                line=re.sub(r'(?i)\b[a-z][a-z0-9+.-]*://[^\s<>]+','[URL]',line)
                if re.fullmatch(r'[A-Za-z0-9+/=]{48,}\s*',line) or re.search(r'(?i)(?:password|passphrase|token|secret|authorization|api[_-]?key)\s*[:=]|-----BEGIN .*PRIVATE KEY',line):
                    line='[…]\n'
                chunks.append(line)
            end=stream.tell()
            return {'id':ident,'offset':start,'next':end,'more':end<info.st_size and end>start,'text':''.join(chunks)}

    def setup_progress(self, job, ticket):
        status = 'refreshing' if job.get('kind') == 'check' else 'installing'
        progress = {'ok': True, 'status': status, 'ticket': ticket}
        if 'elapsed' in job:
            progress['elapsed'] = job['elapsed']
        activity = job.get('activity') or job.get('waiting')
        if activity:
            progress['activity'] = dict(activity, phase=activity.get('phase', 'wait'))
        lines = []
        for line in job.get('log', '').splitlines():
            package = re.match(r'^(Unpacking|Setting up|Processing triggers for|Selecting previously unselected package) ([a-z0-9][a-z0-9+.:-]{0,160})(?:\s|$)', line)
            if package:
                lines.append(' '.join(package.groups()))
            elif line in ('Reading package lists...', 'Building dependency tree...', 'Reading state information...',
                          'Preconfiguring packages ...', 'performing post-bootstrap initialization ... ok', 'syncing data to disk ... ok'):
                lines.append(line)
            elif re.fullmatch(r'APT: SIG(?:TERM|KILL) systemctl \(PID [0-9]{1,10}\)', line):
                lines.append(line)
            elif re.match(r'^Creating new PostgreSQL cluster [0-9]{1,2}/[A-Za-z0-9_-]+ \.\.\.$', line):
                lines.append(line)
            elif re.match(r'^(Get|Hit):\d+ ', line):
                lines.append(line.split(' ', 1)[0])
        if lines:
            progress['log'] = '\n'.join(lines[-50:])
        return progress

    def request_pg(self, q):
        inspect = q['op'] == 'inspect'
        if inspect and (os.geteuid() != 0 or not self.job_folder()):
            return self.inspect_pg()
        folder = self.job_folder(not inspect)
        with open(os.path.join(folder, 'lock'), 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            ticket = os.path.join(folder, 'ticket')
            stored = ''
            if os.path.isfile(ticket):
                with open(ticket) as f: stored = f.read(33)
            if q['op'] in ('resetPreview','resetApply'):
                return self.reset(q,folder)
            if q['op'] == 'provision':
                return self.provision(q)
            if q['op'] == 'repairForwarding':
                port = q.get('port')
                self.check_port(port)
                self.pg_socket(port)
                return {'ok': True, 'changed': bool(self.ssh_forwarding(port))}
            job = self.job() or {}
            if inspect:
                if job.get('running') and re.fullmatch('[a-f0-9]{32}', stored):
                    return self.setup_progress(job, stored)
                state=self.inspect_pg()
                if state['status']=='ready' and stored and job.get('kind')=='package' and job.get('exit')==0:
                    state['managedInstall']=True
                return state
            if q['op'] == 'watch':
                if not stored or stored != q.get('ticket') or not job: return {'ok': True, 'status': 'failed'}
                output=self.package_output(folder,q,job.get('running')) if 'logOffset' in q else {}
                progress=self.setup_progress(job,stored)
                if 'logOffset' in q:
                    progress.pop('log',None)
                    progress['output']=output
                if output.get('more'):return progress
                if not job.get('running') and job.get('exit') and (job['exit'] == 75 or
                        re.search(r'(?m)^E: (?:Could not get lock /var/lib/dpkg/lock\b|Unable to acquire the dpkg frontend lock\b)', job.get('log', ''))):
                    return dict(progress, ok=False, error='The package manager is busy on this server. Try again later.')
                if not job.get('running') and job.get('kind') == 'check':
                    return dict(self.inspect_pg(allow_refresh=False) if job.get('exit') == 0 else {'ok': True, 'status':'refresh_failed'}, **({'output':output} if output else {}))
                if job.get('running'):
                    return progress
                status = 'ready' if job.get('exit') == 0 and self.installed() == 'ready' else 'failed'
                return dict(progress, status=status)
            if job.get('running') and stored:
                return self.setup_progress(job, stored)
            before = self.inspect_pg()
            refresh = q['op'] == 'refresh'
            if before['status'] != ('refresh_offer' if refresh else 'offer') or before['snapshot'] != q.get('snapshot'):
                return before
            if refresh:
                command = [self.need('apt-get'), '-o', 'APT::Update::Error-Mode=any', 'update']
            else:
                packed = base64.b64encode(zlib.compress(source_code().encode())).decode('ascii')
                runner = ("import base64,zlib,sys;s=zlib.decompress(base64.b64decode('" + packed + "')).decode();"
                          "g={'__name__':'nito_pg_job','__nito_source__':s};exec(compile(s,'<nito>','exec'),g);"
                          "sys.exit(g['PgPackages']({}).install_pg(sys.argv[1]))")
                command = [self.trusted(sys.executable), '-I', '-c', runner, before['snapshot']]
            stored = secrets.token_hex(16)
            with open(ticket, 'w') as f: f.write(stored)
            self.package_job(self.manager()[0], 'check' if refresh else 'package', command)
            return {'ok': True, 'status': 'refreshing' if refresh else 'installing', 'ticket': stored}

class ValkeySetup(PgPackages):
    def job_folder(self, create=False, directory=None):
        return super().job_folder(create, directory or 'run/nito-valkey')

    def valkey_probe(self):
        import socket
        import errno
        try:
            sock = socket.create_connection(('127.0.0.1', self.valkey_port), 2)
        except OSError as error:
            return 'absent' if error.errno == errno.ECONNREFUSED else 'blocked'
        with sock:
            try:
                sock.sendall(b'*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n')
                with sock.makefile('rb') as stream:
                    line = stream.readline(256)
                    if re.fullmatch(rb'\$[1-9][0-9]{0,4}\r\n', line):
                        size = int(line[1:-2])
                        data = stream.read(size + 2)
                        if len(data) == size + 2 and data.endswith(b'\r\n') and re.search(rb'(?m)^valkey_version:[0-9]+\.', data):
                            return 'ready'
                    elif line.startswith((b'-NOAUTH ', b'-NOPERM ')) and self.valkey_listener() is True:
                        return 'ready'
            except OSError:
                pass
        return 'blocked'

    def valkey_listener(self):
        ss = self.tool('ss')
        if not ss:
            return None
        code, rows, _ = self.text([ss, '-H', '-ltnp', 'sport = :%d' % self.valkey_port])
        if code:
            return None
        listeners = [row for row in rows.splitlines() if row.strip()]
        if listeners:
            return all('"valkey-server"' in row for row in listeners)
        return None

    def valkey_local(self):
        for name in ('tcp', 'tcp6'):
            path = self.path('proc/net/' + name)
            if name == 'tcp6' and not os.path.exists(path):
                continue
            with open(path, encoding='ascii') as entries:
                next(entries, None)
                for entry in entries:
                    parts = entry.split()
                    if len(parts) < 4:
                        return False
                    if parts[3] != '0A' or not parts[1].endswith(':%04X' % self.valkey_port):
                        continue
                    address = bytes.fromhex(parts[1].split(':')[0])
                    if sys.byteorder == 'little':
                        address = b''.join(address[i:i+4][::-1] for i in range(0, len(address), 4))
                    if not ipaddress.ip_address(address).is_loopback:
                        return False
        return True

    def valkey_service(self):
        if self.tool('systemctl') and os.path.isdir(self.path('run/systemd/system')):
            return [self.tool('systemctl'), 'start', 'valkey-server.service' if self.tool('apt-get') else 'valkey.service']
        if self.tool('rc-service'):
            return [self.tool('rc-service'), 'valkey', 'start']

    def valkey_config(self):
        paths = [self.path(p) for p in ('etc/valkey/valkey.conf', 'etc/valkey.conf') if os.path.lexists(self.path(p))]
        if len(paths) != 1:
            return False
        info = os.lstat(paths[0])
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024**2 or info.st_mode & 0o002:
            return False
        settings = {}
        with open(paths[0], encoding='utf-8', errors='replace') as config:
            for line in config:
                fields = line.strip().split()
                if not fields or fields[0].startswith('#'):
                    continue
                key = fields[0].lower()
                if key in ('include', 'loadmodule', 'replicaof', 'slaveof') or key in settings:
                    return False
                if key in ('port', 'bind', 'protected-mode', 'tls-port', 'cluster-enabled'):
                    settings[key] = fields[1:]
        host = settings.get('bind', [])
        return ('127.0.0.1' in host and set(host) <= {'127.0.0.1', '::1', '-::1'}
                and settings.get('protected-mode') == ['yes'] and settings.get('port', ['6379']) == ['6379']
                and settings.get('tls-port', ['0']) == ['0'] and settings.get('cluster-enabled', ['no']) == ['no'])

    def valkey_install(self):
        if any(os.path.lexists(self.path(p)) for p in ('etc/valkey', 'etc/valkey.conf', 'var/lib/valkey')):
            return False
        name, tool = self.package_manager()
        release = self.release()
        family = set((release.get('ID', '') + ' ' + release.get('ID_LIKE', '')).lower().split())
        if not family.intersection(PG_FAMILIES.get('dnf' if name == 'yum' else name, set())):
            return False
        if name == 'apt':
            apt = shlex.quote(tool)
            command = [self.need('sh'), '-c', apt + ' -o APT::Update::Error-Mode=any update && exec ' + apt +
                       ' -y --no-remove --no-upgrade --no-install-recommends -o DPkg::Lock::Timeout=120 install valkey-server']
        elif name in ('dnf', 'yum'):
            code, output, _ = self.text([tool, '-q', 'list', '--available', 'valkey'], timeout=20)
            if code or not re.search(r'(?m)^valkey(?:[.][a-zA-Z0-9_]+)?[ \t]+[0-9]', output):
                return False
            command = [tool, '-y', 'install', 'valkey']
        elif name == 'apk':
            command = [tool, '--wait', '120', 'add', 'valkey', 'valkey-openrc']
        elif name == 'zypper':
            code, output, _ = self.text([tool, '--non-interactive', '--xmlout', 'search', '-s', '-x', 'valkey'], timeout=20)
            if code:
                return False
            try:
                if not any(item.get('kind') == 'package' and item.get('name') == 'valkey' for item in ET.fromstring(output).iter('solvable')):
                    return False
            except ET.ParseError:
                return False
            command = [tool, '--non-interactive', 'install', 'valkey']
        elif name == 'pacman':
            code, output, _ = self.text([tool, '-Si', 'valkey'])
            if code or not re.search(r'(?m)^Name[ \t]*:[ \t]*valkey[ \t]*$', output):
                return False
            command = [tool, '-S', '--needed', '--noconfirm', 'valkey']
        else:
            return False
        self.start_job('package', command)
        return True

    def valkey_request(self, q):
        port = q.get('port')
        if (type(port) != int or not 1 <= port <= 65535 or port == self.port or type(q.get('denied')) != bool
                or q['op'] not in ('valkeyConnect', 'valkeyWatch') or (q['op'] == 'valkeyWatch' and port != 6379)):
            fail('The server management request is invalid.')
        self.valkey_port = port
        folder = self.job_folder(True)
        with open(os.path.join(folder, 'lock'), 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            job = self.job() if port == 6379 else None
            if job and job['running']:
                return dict(ok=True, status='installing')
            if q['op'] == 'valkeyWatch' and (not job or job['exit'] != 0):
                return dict(ok=True, status='failed')
            if self.valkey_listener() is False:
                return dict(ok=True, status='blocked')
            status = self.valkey_probe()
            if status == 'absent':
                if port != 6379 or not self.valkey_local():
                    return dict(ok=True, status='blocked')
                start = self.valkey_service()
                if not start:
                    return dict(ok=True, status='failed')
                if not self.tool('valkey-server'):
                    if q['op'] == 'valkeyConnect' and self.valkey_install():
                        return dict(ok=True, status='installing')
                    return dict(ok=True, status='failed')
                if not self.valkey_config() or self.text(start, timeout=20)[0]:
                    return dict(ok=True, status='failed')
                for _ in range(20):
                    status = self.valkey_probe()
                    if status != 'absent':
                        break
                    time.sleep(0.15)
            if status != 'ready' or not self.valkey_local():
                return dict(ok=True, status='blocked')
            if q['denied'] and not self.ssh_forwarding(port, valkey=True):
                return dict(ok=True, status='denied')
            return dict(ok=True, status='ready')

def pg_main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C')
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST: fail('The server management request is too large.')
        q = json.loads(raw)
        if not isinstance(q, dict) or q.get('op') not in ('inspect', 'refresh', 'apply', 'watch', 'provision', 'repairForwarding', 'resetPreview', 'resetApply', 'valkeyConnect', 'valkeyWatch'):
            fail('The server management request is invalid.')
        login = context()
        if q['op'] != 'inspect' and os.geteuid() != 0:
            response = elevate(q, login)
        else:
            q.pop('sudoPassword', None)
            if q['op'] in ('valkeyConnect', 'valkeyWatch'):
                response = ValkeySetup(login).valkey_request(q)
            else:
                response = PgPackages(login).request_pg(q)
    except Error as e:
        response = {'ok': False, 'code': e.code, 'error': str(e)}
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        response = {'ok': False, 'code': 'unsupported', 'error': 'The server operation could not be completed safely.'}
    sys.stdout.buffer.write(encoded(response) + b'\n')

if __name__ == '__main__':
    pg_main()
