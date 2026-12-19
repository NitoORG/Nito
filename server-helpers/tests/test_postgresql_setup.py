import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zlib

if os.name != 'posix':
    if __name__ == '__main__':
        sys.exit(0)
    raise unittest.SkipTest('The remote server helper targets Linux.')

import pwd

SRC = Path(__file__).resolve().parents[1] / 'src'
packed = base64.b64encode(zlib.compress((SRC / 'server_system_remote.py').read_bytes(), 9)).decode()
ssh_packed = base64.b64encode(zlib.compress((SRC / 'server_key_remote.py').read_bytes(), 9)).decode()
databases = base64.b64encode(zlib.compress((SRC / 'server_postgresql_remote.py').read_bytes(), 9)).decode()
SOURCE = ("_pg_ssh=b'" + ssh_packed + "'\nimport base64,zlib\n_nito_entry=__name__\n__name__='nito_system'\n"
          "exec(compile(zlib.decompress(base64.b64decode(b'" + packed + "')),'<nito-system>','exec'))\n"
          "__name__=_nito_entry\nexec(compile(zlib.decompress(base64.b64decode(b'" + databases + "')),'<nito-databases>','exec'))\n")
module = {'__name__': 'nito_setup_test', '__nito_source__': SOURCE}
exec(compile(SOURCE, '<test>', 'exec'), module)
Packages = module['PgPackages']

class PackagesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pg = Packages({}, str(self.root), owner=os.getuid(), trusted=lambda path: path)
        self.pg.tool = lambda name: '/usr/bin/' + name
        self.pg.manager = lambda: (self.manager, '/usr/bin/' + self.manager)
        self.pg.release = lambda: {'ID': self.family}
        self.pg.text = self.query
        self.family, self.manager = 'debian', 'apt'
        self.output = 'postgresql-19:\n  Installed: (none)\n  Candidate: (none)\npostgresql-18:\n  Installed: (none)\n  Candidate: 18.7-1\n'
        self.calls = []
        (self.root / 'run/systemd/system').mkdir(parents=True)
        (self.root / 'var/service').mkdir(parents=True)

    def query(self, args, timeout=20):
        self.calls.append(args)
        if '--pretend' in args:
            return 0, 'USE="server ssl"', ''
        return 0, self.output, ''

    def test_versioned_client(self):
        client = self.root / 'usr/pgsql-17/bin/psql'
        client.parent.mkdir(parents=True)
        client.touch()
        self.pg.tool = lambda name: None
        with patch.object(self.pg, 'as_postgres', return_value=b'17') as run:
            self.assertEqual(self.pg.admin('/run/postgresql', 5432, 'SELECT 17'), '17')
            self.assertEqual(run.call_args.args[0][0], str(client))
        ready = client.with_name('pg_isready')
        ready.touch()
        self.assertEqual(self.pg.pg_client('pg_isready'),str(ready))

    def test_forwarding_after_provision(self):
        role = 'nito_0123456789abcdef'
        q = dict(op='provision',user=role,port=5433,password='A1b2C3d4E5f6G7')
        self.pg.pg_socket = Mock(return_value='/run/postgresql')
        self.pg.admin = Mock(side_effect=['180000','','','',''])
        self.pg.protect_port = Mock()
        self.pg.local_auth = Mock()
        self.pg.ssh_forwarding = Mock()
        response = self.pg.provision(q)
        self.assertEqual(response,dict(ok=True,status='configured',user=role,db=role,port=5433))
        self.pg.protect_port.assert_called_once_with(5433)
        self.pg.ssh_forwarding.assert_called_once_with(5433)
        self.pg.ssh_forwarding.reset_mock()
        self.pg.admin.side_effect = ['180000','','','','']
        self.pg.local_auth.side_effect = module['Error']('refused')
        with self.assertRaises(module['Error']):
            self.pg.provision(q)
        self.pg.ssh_forwarding.assert_not_called()

    def test_repair_only(self):
        self.pg.port = 22
        self.pg.pg_socket = Mock(return_value='/run/postgresql')
        self.pg.protect_port = self.pg.admin = self.pg.provision = Mock(side_effect=AssertionError)
        self.pg.ssh_forwarding = Mock(side_effect=[True,None])
        request = dict(op='repairForwarding', port=5432)
        for port in (0,-1,22,65536,True,'5432',None):
            with self.assertRaises(module['Error']):
                self.pg.request_pg(dict(request,port=port))
        self.pg.pg_socket.assert_not_called()
        self.pg.ssh_forwarding.assert_not_called()
        self.pg.text = Mock(return_value=(0,'LISTEN 0 128 127.0.0.1:5432 other',''))
        with self.assertRaises(module['Error']):
            self.pg.request_pg(request)
        self.pg.text.return_value = (0,'LISTEN 0 128 127.0.0.1:5432 postgres','')
        for expected in (True,False):
            self.assertEqual(self.pg.request_pg(request),dict(ok=True,changed=expected))
        self.assertEqual(self.pg.pg_socket.call_count,2)
        self.assertEqual(self.pg.ssh_forwarding.call_count,2)
        self.pg.pg_socket.side_effect = module['Error']('unavailable')
        with self.assertRaises(module['Error']):
            self.pg.request_pg(request)
        self.assertEqual(self.pg.ssh_forwarding.call_count,2)

    def test_existing_read_only(self):
        self.assertEqual(self.pg.installed(), '')
        (self.root / 'usr/bin').mkdir(parents=True)
        (self.root / 'usr/bin/psql').touch()
        self.assertEqual(self.pg.installed(), '')
        (self.root / 'usr/bin/postgres').touch()
        for version, state in ((16, 'older'), (17, 'ready'), (18, 'ready'), (19, 'ready'), (20, 'ready')):
            self.output = 'postgres (PostgreSQL) %d.1' % version
            self.assertEqual(self.pg.inspect_pg(), {'ok': True, 'status': state})
        self.output = 'unrecognized'
        self.assertEqual(self.pg.installed(), 'unknown')

    def test_untrusted_binary_is_present_without_version(self):
        binary = self.root / 'usr/local/pgsql/bin/postgres'
        binary.parent.mkdir(parents=True)
        binary.touch()
        self.pg.trusted = lambda path: module['fail']('A required server program has unsafe ownership or permissions.')
        self.assertEqual(self.pg.installed(), 'unknown')
        self.assertEqual(self.pg.inspect_pg(), {'ok': True, 'status': 'unknown'})
        self.assertEqual(self.calls, [])

    def test_stale_data(self):
        data = self.root / 'var/lib/pgsql/data'
        data.mkdir(parents=True)
        (data / 'PG_VERSION').write_text('17')
        self.assertEqual(self.pg.inspect_pg()['status'], 'data')
        self.assertEqual(self.calls, [])

    def test_configured_repositories(self):
        cases = [('debian', 'apt', 'postgresql-17:\n  Installed: (none)\n  Candidate: 17.12-0+deb13u1\n', 'postgresql-17'),
                 ('debian', 'apt', self.output, 'postgresql-18'),
                 ('ubuntu', 'apt', self.output, 'postgresql-18'),
                 ('proxmox', 'apt', self.output, 'postgresql-18'),
                 ('fedora', 'dnf', 'postgresql-server.x86_64 18.7-2 base', 'postgresql-server'),
                 ('almalinux', 'dnf', 'postgresql19-server.x86_64 19.0-1 repo', 'postgresql19-server'),
                 ('rhel', 'yum', 'postgresql18-server.x86_64 18.7-2 repo', 'postgresql18-server'),
                 ('cloudlinux', 'microdnf', 'postgresql18-server 18.7-2', 'postgresql18-server'),
                 ('opensuse-tumbleweed', 'zypper', '<stream><solvable kind="package" name="postgresql18-server" edition="18.7-1"/></stream>', 'postgresql18-server'),
                 ('arch', 'pacman', 'Name : postgresql\nVersion : 19.0-1\n', 'postgresql'),
                 ('alpine', 'apk', 'postgresql18 policy:\n  18.7-r0:\n    repo\n', 'postgresql18'),
                 ('gentoo', 'emerge', 'dev-db/postgresql-18.7', 'dev-db/postgresql:18'),
                 ('void', 'xbps', 'postgresql18-18.7_1', 'postgresql18')]
        with patch.object(subprocess, 'call', side_effect=AssertionError('inspection mutated host')):
            for self.family, self.manager, self.output, package in cases:
                with self.subTest(self.family):
                    result = self.pg.inspect_pg()
                    self.assertEqual(result['status'], 'offer')
                    self.assertEqual(result['package'], package)
                    self.assertIn(result['major'], (17, 18, 19))
                    self.assertRegex(result['snapshot'], '^[a-f0-9]{64}$')

    def test_unavailable(self):
        for self.family, self.manager, self.output in [('debian', 'apt', 'postgresql-18:\n  Candidate: (none)'),
                    ('unsupported', 'apt', self.output), ('fedora', 'dnf', 'postgresql-server.x86_64 16.8-1 repo'),
                    ('fedora', 'dnf', 'postgresql-server.x86_64 19.0~beta1-1 repo')]:
            self.assertEqual(self.pg.inspect_pg()['status'], 'unavailable')
        self.family, self.manager = 'arch', 'pacman'
        (self.root / 'run/systemd/system').rmdir()
        self.assertIsNone(self.pg.candidate())

    def test_apt_refresh_offer(self):
        config = self.root / 'etc/apt/sources.list'
        config.parent.mkdir(parents=True)
        config.touch()
        self.output = ''
        for release in ({'ID':'ubuntu','VERSION_ID':'26.04'}, {'ID':'proxmox'},
                        {'ID':'linuxmint','ID_LIKE':'ubuntu debian'}, {'ID':'debian','VERSION_ID':'14'}):
            with self.subTest(release):
                self.pg.release = lambda: release
                self.assertEqual(self.pg.inspect_pg()['status'], 'refresh_offer')
                self.assertEqual(self.pg.inspect_pg(allow_refresh=False)['status'], 'unavailable')
        self.pg.release = lambda: {'ID':'unsupported'}
        self.assertEqual(self.pg.inspect_pg()['status'], 'unavailable')
        self.pg.release = lambda: {'ID':'ubuntu'}
        lists = self.root / 'var/lib/apt/lists'
        lists.mkdir(parents=True)
        (lists / 'ubuntu_Packages.lz4').touch()
        self.assertEqual(self.pg.inspect_pg()['status'], 'refresh_offer')
        self.assertEqual(self.pg.inspect_pg(allow_refresh=False)['status'], 'unavailable')

    def test_pi_apt_lists(self):
        config = self.root / 'etc/apt/sources.list.d/debian.sources'
        config.parent.mkdir(parents=True)
        config.write_text('Types: deb\nSuites: trixie\nComponents: main\n')
        lists = self.root / 'var/lib/apt/lists'
        lists.mkdir(parents=True)
        (lists / 'debian_binary-arm64_Packages.lz4').touch()
        for self.family in ('debian', 'raspbian'):
            self.output = 'postgresql:\n  Candidate: 15+248+deb12u1\n'
            with patch.object(subprocess, 'call', side_effect=AssertionError):
                offer = self.pg.inspect_pg()
                self.assertEqual((offer['status'], offer['aptMajor']), ('refresh_offer', 15))
                self.assertEqual(self.pg.inspect_pg(False), dict(ok=True, status='unavailable', aptMajor=15))
                self.output = 'postgresql-17:arm64:\n  Installed: (none)\n  Candidate: 17.12-0+deb13u1\n'
                result = self.pg.inspect_pg(False)
                self.assertEqual((result['status'],result['package'],result['major']), ('offer','postgresql-17',17))

    def test_debian_empty_lists(self):
        self.pg.release = lambda: {'ID':'debian','VERSION_ID':'13'}
        self.output = ''
        self.assertEqual(self.pg.inspect_pg()['status'], 'unavailable')
        config = self.root / 'etc/apt/sources.list.d/debian.sources'
        config.parent.mkdir(parents=True)
        config.write_text('Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\nComponents: main\n')
        offer = self.pg.inspect_pg()
        self.assertEqual(offer['status'], 'refresh_offer')
        with patch.object(self.pg, 'start_job') as launch:
            for operation, stamp in [('apply',offer['snapshot']), ('refresh','0'*64)]:
                self.assertEqual(self.pg.request_pg({'op':operation,'snapshot':stamp}), offer)
            launch.assert_not_called()
            started = self.pg.request_pg({'op':'refresh','snapshot':offer['snapshot']})
            self.assertEqual(started['status'], 'refreshing')
            launch.assert_called_once_with('check',['/usr/bin/apt-get','-o','APT::Update::Error-Mode=any','update'])
            watch = {'op':'watch','ticket':started['ticket']}
            with patch.object(self.pg, 'job', return_value={'kind':'check','running':True}):
                self.assertEqual(self.pg.request_pg(watch), started)
                self.assertEqual(self.pg.request_pg({'op':'refresh','snapshot':offer['snapshot']}), started)
            with patch.object(self.pg, 'job', return_value={'kind':'check','exit':1}):
                self.assertEqual(self.pg.request_pg(watch)['status'], 'refresh_failed')
            with patch.object(self.pg, 'job', return_value={'kind':'check','exit':0}):
                self.assertEqual(self.pg.request_pg(watch)['status'], 'unavailable')
                self.output = 'postgresql-17:\n  Installed: (none)\n  Candidate: 17.12-0+deb13u1\n'
                result = self.pg.request_pg(watch)
                self.assertEqual((result['status'],result['package'],result['major']), ('offer','postgresql-17',17))
            self.assertEqual(launch.call_count, 1)

    def test_consent_snapshot_and_ticket(self):
        offer = self.pg.inspect_pg()
        with patch.object(self.pg, 'start_job') as launch:
            result = self.pg.request_pg({'op':'apply', 'snapshot':'0'*64})
            self.assertEqual(result, offer)
            launch.assert_not_called()
            result = self.pg.request_pg({'op':'apply', 'snapshot':offer['snapshot']})
            self.assertEqual(result['status'], 'installing')
            self.assertRegex(result['ticket'], '^[a-f0-9]{32}$')
            self.assertEqual(launch.call_count, 1)
            argv = launch.call_args.args[1]
            self.assertEqual(argv[-1], offer['snapshot'])
            self.assertLess(len(argv[3]), 120*1024)
            self.assertNotRegex(argv[3], r'[%$]')
            with patch.object(self.pg, 'job', return_value={'running':True}):
                self.assertEqual(self.pg.request_pg({'op':'apply','snapshot':offer['snapshot']}), result)
                self.assertEqual(self.pg.request_pg({'op':'watch','ticket':result['ticket']}), result)
                self.assertEqual(self.pg.request_pg({'op':'watch','ticket':'wrong'})['status'], 'failed')
                self.assertEqual(launch.call_count, 1)
            with patch.object(self.pg, 'job', return_value={'running':False, 'exit':1}):
                self.assertEqual(self.pg.request_pg({'op':'watch','ticket':result['ticket']})['status'], 'failed')
        with patch.object(subprocess, 'call') as command:
            self.output = self.output.replace('18.7', '18.8')
            self.assertEqual(self.pg.install_pg(offer['snapshot']), 1)
            command.assert_not_called()

    def test_install_and_native_start(self):
        offer = self.pg.inspect_pg()
        with patch.object(self.pg, 'binaries', side_effect=[(set(),False),({18},True)]), \
                patch.object(subprocess, 'call', return_value=0) as install, patch.object(self.pg, 'start_pg', return_value=0) as start:
            self.assertEqual(self.pg.install_pg(offer['snapshot']), 0)
            self.assertIn('postgresql-18=18.7-1', install.call_args.args[0])
            self.assertIn('--no-remove', install.call_args.args[0])
            self.assertIn('DPkg::Lock::Timeout=600', install.call_args.args[0])
            start.assert_called_once_with('apt','postgresql-18',18)
        self.output = '18 main 5432 online postgres /data /log'
        with patch.object(subprocess,'call') as run:
            self.assertEqual(self.pg.start_pg('apt','postgresql-18',18), 0)
            run.assert_not_called()
        self.output = '17 main 5432 online postgres /data /log'
        self.assertEqual(self.pg.start_pg('apt','postgresql-18',18), 1)
        data = self.root / 'var/lib/postgres/data'
        data.mkdir(parents=True)
        (data / 'keep').write_text('keep')
        with patch.object(subprocess, 'call') as run:
            self.assertEqual(self.pg.start_pg('pacman','postgresql',18), 1)
            run.assert_not_called()

    def test_service_managers(self):
        for manager, package, unit in (('dnf','postgresql19-server','postgresql-19'), ('yum','postgresql-server','postgresql'),
                                       ('microdnf','postgresql18-server','postgresql-18'), ('zypper','postgresql18-server','postgresql'),
                                       ('pacman','postgresql','postgresql'), ('emerge','dev-db/postgresql:18','postgresql-18')):
            major = 19 if '19' in package else 18
            with self.subTest(manager), patch.object(subprocess,'call',return_value=0) as run:
                self.assertEqual(self.pg.start_pg(manager,package,major), 0)
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(commands[-2:], [['/usr/bin/systemctl','start',unit + '.service'],
                                                  ['/usr/bin/systemctl','is-active','--quiet',unit + '.service']])
                if manager in ('dnf','yum','microdnf'):
                    self.assertIn('initdb' if package != 'postgresql-server' else '--initdb', commands[0])
                if manager == 'pacman':
                    self.assertIn('--auth-host=scram-sha-256', commands[0])
        (self.root / 'run/systemd/system').rmdir()
        with patch.object(subprocess,'call',return_value=0) as run, patch.object(self.pg, 'as_postgres'):
            self.assertEqual(self.pg.start_pg('apk','postgresql18',18), 0)
            self.assertEqual(run.call_args.args[0], ['/usr/bin/rc-service','postgresql','status'])
        runscript = self.root / 'etc/sv/postgresql18/run'
        runscript.parent.mkdir(parents=True)
        runscript.touch()
        (runscript.parent / 'supervise').mkdir()
        ready = (runscript.parent / 'supervise/ok')
        os.mkfifo(ready)
        self.addCleanup(os.close, os.open(ready, os.O_RDONLY | os.O_NONBLOCK))
        with patch.object(subprocess,'call',return_value=0) as run, patch.object(self.pg, 'runit_wait', wraps=self.pg.runit_wait) as waited:
            self.assertEqual(self.pg.start_pg('xbps','postgresql18',18), 0)
            waited.assert_called_once_with(str(self.root / 'var/service/postgresql18'))
            self.assertEqual((self.root / 'var/service/postgresql18').resolve(), runscript.parent)
            self.assertIn('up', run.call_args.args[0])
            os.chmod(self.root / 'var/service', 0o777)
            run.reset_mock()
            self.assertEqual(self.pg.start_pg('xbps','postgresql18',18), 1)
            run.assert_not_called()

    def test_alpine_cluster_start(self):
        data = self.root / 'var/lib/postgresql/18/data'
        data.mkdir(parents=True)
        with patch.object(subprocess, 'call', return_value=0) as run, patch.object(self.pg, 'as_postgres') as init:
            self.assertEqual(self.pg.start_pg('apk', 'postgresql18', 18), 0)
            start = run.call_args_list[0]
            self.assertEqual(start[0][0], ['/usr/bin/rc-service', 'postgresql', 'start'])
            if sys.version_info >= (3, 9):
                self.assertEqual(start[1]['umask'], 0o022)
            else:
                self.assertTrue(callable(start[1]['preexec_fn']))
            self.assertIn('--auth-host=scram-sha-256', init.call_args[0][0])
            self.assertIn('--auth-local=peer', init.call_args[0][0])
            run.reset_mock()
            (data / 'keep').touch()
            self.assertEqual(self.pg.start_pg('apk', 'postgresql18', 18), 1)
            init.assert_called_once()
            run.assert_not_called()

    def test_alpine_legacy_service_mask(self):
        (self.root / 'var/lib/postgresql/18/data').mkdir(parents=True)
        service = self.root / 'rc-service'
        service.write_text('#!/bin/sh\nif [ "$2" = start ]; then umask > "$0.mask"; fi\n')
        service.chmod(0o700)
        self.pg.tool = lambda name: str(service) if name == 'rc-service' else '/usr/bin/' + name
        before = os.umask(0o077)
        try:
            with patch.object(sys, 'version_info', (3, 8)), patch.object(self.pg, 'as_postgres'):
                self.assertEqual(self.pg.start_pg('apk', 'postgresql18', 18), 0)
            self.assertEqual(int((self.root / 'rc-service.mask').read_text(), 8), 0o022)
            self.assertEqual(os.umask(0o077), 0o077)
        finally:
            os.umask(before)

    def test_legacy_postgres_subprocess(self):
        def run(args, input, stdout, stderr, cwd, timeout, env):
            self.assertEqual((stdout, stderr), (subprocess.PIPE, subprocess.PIPE))
            self.assertEqual(input, b'SELECT 1')
            return subprocess.CompletedProcess(args, 0, b'1', b'')
        with patch.object(subprocess, 'run', run):
            self.assertEqual(self.pg.as_postgres(['/usr/bin/psql'], b'SELECT 1'), b'1')

    def test_failed_install_and_missing_service(self):
        offer = self.pg.inspect_pg()
        with patch.object(subprocess,'call',return_value=1), patch.object(self.pg,'start_pg') as start:
            self.assertEqual(self.pg.install_pg(offer['snapshot']), 1)
            start.assert_not_called()
        with patch.object(subprocess,'call',return_value=1):
            self.assertEqual(self.pg.start_pg('zypper','postgresql18-server',18), 1)
        self.family, self.manager = 'alpine', 'apk'
        self.pg.tool = lambda name: None
        self.assertIsNone(self.pg.candidate())

    def test_apt_guard_and_busy_result(self):
        apt = self.root / 'usr/lib/apt'
        apt.mkdir(parents=True)
        (apt / 'apt.systemd.daily').touch()
        state = self.root / 'var/lib/apt'
        state.mkdir(parents=True)
        query = self.pg.text
        self.pg.text = lambda args, timeout=20: (0, "StateDir='/var/lib/apt/'\n", '') if 'apt-config' in args[0] else query(args, timeout)
        offer = self.pg.inspect_pg()
        self.assertFalse((state / 'daily_lock').exists())
        with patch.object(self.pg, 'start_job') as launch:
            started = self.pg.request_pg({'op':'apply','snapshot':offer['snapshot']})
            argv = launch.call_args.args[1]
            self.assertEqual(argv[:3], [sys.executable, '-I', '-c'])
            self.assertEqual(argv[5], str(state / 'daily_lock'))
            self.assertTrue(Path(argv[4]).is_file())
            self.assertEqual(argv[-1], offer['snapshot'])
        for code, log in [(75,''),(1,'E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 21107 (unattended-upgr)')]:
            with patch.object(self.pg,'job',return_value={'kind':'package','running':False,'exit':code,'log':log}):
                result = self.pg.request_pg({'op':'watch','ticket':started['ticket']})
                self.assertFalse(result['ok'])
                self.assertEqual(result['error'], 'The package manager is busy on this server. Try again later.')

    def test_running_setup_reattaches_and_filters_package_output(self):
        folder = Path(self.pg.job_folder(True))
        ticket = 'e' * 32
        (folder / 'ticket').write_text(ticket)
        job = {'kind':'package', 'running':True, 'elapsed':87, 'activity':{'phase':'wait', 'program':'unattended-upgrade','pid':21107,'hookPid':21991},
               'log':'Get:2 https://secret.invalid/path?p=secret\nSetting up postgresql-17 (17.12) ...\nprivate hook output\n'}
        with patch.object(os, 'geteuid', return_value=0), patch.object(self.pg, 'job', return_value=job), patch.object(self.pg, 'start_job') as launch:
            reopened = self.pg.request_pg({'op':'inspect'})
            self.assertEqual(reopened, self.pg.request_pg({'op':'watch','ticket':ticket}))
            self.assertEqual((reopened['elapsed'], reopened['activity']['hookPid'], reopened['log']), (87,21991,'Get:2\nSetting up postgresql-17'))
            self.assertEqual((reopened['status'], reopened['ticket']), ('installing',ticket))
            launch.assert_not_called()

    def test_unprivileged_account_without_elevation(self):
        self.pg.tool = lambda name: None if name in ('sudo','doas') else '/usr/bin/' + name
        with patch.object(os,'geteuid',return_value=1001), self.assertRaises(module['Error']) as error:
            self.pg.inspect_pg()
        self.assertEqual(error.exception.code, 'no_sudo')

    def test_log_cursor_and_private_values(self):
        (self.root/'kind').write_text('package')
        log=self.root/'log'
        lines=['Package step %d: details from the installer\n' % i for i in range(2500)]
        log.write_text(''.join(lines)+'password=private-value\nGet: https://user:secret@example.invalid/repo\nlast')
        q={'logOffset':0,'logId':''}
        text=''
        while True:
            out=self.pg.package_output(self.root,q,True)
            self.assertEqual(out['offset'],q['logOffset'])
            text+=out['text']
            q={'logOffset':out['next'],'logId':out['id']}
            if not out['more']: break
        self.assertTrue(text.startswith(''.join(lines)))
        self.assertNotIn('private-value',text)
        self.assertNotIn('secret',text)
        self.assertNotIn('last',text)
        self.assertEqual(self.pg.package_output(self.root,q,False)['text'],'last')
        log.write_text('Restarted\n')
        self.assertEqual(self.pg.package_output(self.root,q,False)['offset'],0)

    def test_custom_database_authentication(self):
        record={'type':'host','database':['all'],'user_name':['all'],'address':'127.0.0.1',
                'netmask':'255.255.255.255','auth_method':'scram-sha-256','options':None}
        def verify(rows):
            def sql(query):
                if query=='SHOW ssl': return 'on'
                if 'pg_hba_file_rules' in query: return json.dumps(rows)
                self.fail(query)
            self.pg.local_auth(sql,'nito_1234567890abcdef')
        verify([record])
        for rows in ([dict(record,auth_method='reject'),record],
                     [dict(record,user_name=['+managed']),record],
                     [dict(record,type='hostssl',options=['clientcert=verify-full']),record], []):
            with self.assertRaises(module['Error']):
                verify(rows)

    def test_protocol(self):
        cmd = "s="+repr(SOURCE)+";globals()['__nito_source__']=s;exec(compile(s,'<nito>','exec'))"
        self.assertLess(len(SOURCE.encode()), 144*1024-8192)
        r = subprocess.run([sys.executable,'-I','-c',cmd],input=b'{"op":"invalid"}',capture_output=True,check=True)
        self.assertFalse(json.loads(r.stdout)['ok'])
        self.assertEqual(module['JOB_DIRECTORY'], 'run/nito-postgresql')

@unittest.skipUnless(shutil.which('sshd') and shutil.which('ssh-keygen'), 'OpenSSH')
class ForwardingTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root/'etc/ssh/sshd_config'
        self.config.parent.mkdir(parents=True)
        host = self.root/'host'
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(host)],check=True)
        self.header = 'HostKey %s\n' % host
        self.config.write_text(self.header+'AllowTcpForwarding no\n')
        self.config.chmod(0o640)
        account = pwd.getpwuid(os.getuid())
        login = dict(user=account.pw_name, uid=account.pw_uid, port=22, client='192.0.2.1', server='192.0.2.2')
        self.pg = Packages(login, temp.name, owner=os.getuid())
        ssh = self.pg.ssh_library()
        self.pg.ssh_library = lambda: ssh
        self.pg.pg_client = Mock(return_value='/usr/bin/pg_isready')
        self.pg.text = Mock(return_value=(0,'',''))
        self.daemon = dict(process=dict(pid=1234,executable=shutil.which('sshd')),
                           config=str(self.config), arguments=['-f',str(self.config)])
        self.peer = dict(server='192.0.2.2',client='192.0.2.1',server_port=22)
        self.user = account.pw_name
        self.runtime = ssh.Runtime(dict(login,gid=account.pw_gid,home=account.pw_dir,connection=self.peer),
                                   self.daemon, str(self.root/'state'))
        self.runtime.daemon_check = Mock()
        self.runtime.reload = Mock()
        ssh.Runtime = Mock(return_value=self.runtime)
        ssh.owned_listeners = lambda pid,peer: {42} if pid == 1234 else set()
        self.ssh = ssh

    def valkey(self):
        instance = module['ValkeySetup'](self.pg.login, str(self.root), owner=os.getuid())
        instance.ssh_library = self.pg.ssh_library
        instance.valkey_probe = Mock(return_value='ready')
        instance.valkey_local = Mock(return_value=True)
        instance.tool = Mock(return_value=None)
        instance.start_job = Mock()
        return instance

    def test_valkey_and_postgres(self):
        self.pg.ssh_forwarding(5432)
        server = self.valkey()
        for port in (6379, 6385):
            answer = server.valkey_request(dict(op='valkeyConnect', port=port, denied=True))
            self.assertEqual(answer['status'], 'ready')
        self.pg.ssh_forwarding(5544)
        after = self.runtime.sshd()
        self.assertEqual(after['permitopen'], '127.0.0.1:5432 127.0.0.1:6379 127.0.0.1:6385 127.0.0.1:5544')
        self.assertEqual(after['allowtcpforwarding'], 'local')
        self.assertEqual(self.config.read_text().count('Match User'), 1)
        self.assertEqual(self.runtime.reload.call_count, 4)
        server.start_job.assert_not_called()
        self.assertFalse(server.ssh_forwarding(6385, valkey=True))
        self.runtime.reload.assert_called_with()
        self.assertEqual(self.runtime.reload.call_count, 4)
        with patch.dict(self.runtime.login, user='nito_other'):
            self.assertEqual(self.runtime.sshd()['allowtcpforwarding'], 'no')

    def test_valkey_first_and_rollback(self):
        server = self.valkey()
        request = dict(op='valkeyConnect', port=6395, denied=True)
        self.assertEqual(server.valkey_request(request)['status'], 'ready')
        self.pg.ssh_forwarding(5450)
        self.assertEqual(self.runtime.sshd()['permitopen'], '127.0.0.1:6395 127.0.0.1:5450')
        before = self.config.read_bytes()
        self.runtime.reload.side_effect = [self.ssh.Error('reload'), None]
        self.assertEqual(server.valkey_request(dict(request, port=6379))['status'], 'denied')
        self.assertEqual(before, self.config.read_bytes())

    def test_valkey_policy(self):
        server = self.valkey()
        for rule in ('DisableForwarding yes', 'PermitOpen none', 'ForceCommand internal-sftp', 'PermitOpen 192.0.2.1:5432',
                     'PermitOpen 127.0.0.1:*', 'PermitOpen any', 'PermitOpen 127.0.0.1:6379'):
            with self.subTest(rule=rule):
                original = self.header + 'AllowTcpForwarding local\n' + rule + '\n'
                self.config.write_text(original)
                self.assertEqual(server.valkey_request(dict(op='valkeyConnect', port=6379, denied=True))['status'], 'denied')
                self.assertEqual(self.config.read_text(), original)
        self.runtime.reload.assert_not_called()

    def test_valkey_missing(self):
        server = self.valkey()
        server.valkey_probe.return_value = 'absent'
        server.tool.side_effect = lambda name: '/usr/bin/' + name if name in ('apt-get', 'systemctl', 'sh') else None
        (self.root / 'run/systemd/system').mkdir(parents=True)
        (self.root / 'etc/os-release').write_text('ID=ubuntu\nID_LIKE=debian\n')
        request = dict(op='valkeyConnect', port=6379, denied=True)
        for port in (22, True, 0, '6379', 65536):
            with self.assertRaises(module['Error']):
                server.valkey_request(dict(request, port=port))
        self.assertEqual(server.valkey_request(dict(request, port=6380))['status'], 'blocked')
        server.start_job.assert_not_called()
        self.assertEqual(server.valkey_request(request)['status'], 'installing')
        command = server.start_job.call_args.args[1]
        self.assertIn('--no-remove', command[-1])
        self.assertNotIn('$', command[-1])
        self.assertTrue(command[-1].endswith('install valkey-server'))
        self.assertNotIn('6379', self.config.read_text())
        watch = dict(request, op='valkeyWatch')
        server.job = Mock(return_value=dict(running=True))
        self.assertEqual(server.valkey_request(watch)['status'], 'installing')
        server.job.return_value = dict(running=False, exit=1)
        self.assertEqual(server.valkey_request(watch)['status'], 'failed')
        server.job.return_value = dict(running=False, exit=0)
        server.valkey_probe.return_value = 'ready'
        self.assertEqual(server.valkey_request(watch)['status'], 'ready')
        self.assertEqual(self.runtime.sshd()['permitopen'], '127.0.0.1:6379')
        self.assertEqual(server.start_job.call_count, 1)

    def test_valkey_exact_package(self):
        server = self.valkey()
        for distro, manager, output in (
                ('rocky', 'dnf', 'valkey.x86_64    7.2.16-1   AppStream'),
                ('centos', 'yum', 'valkey.aarch64 6.2.14-1 repo'),
                ('opensuse', 'zypper', '<stream><solvable kind="package" name="valkey"/></stream>'),
                ('arch', 'pacman', 'Name   : valkey\n')):
            (self.root / 'etc/os-release').write_text('ID=' + distro + '\n')
            server.manager = Mock(return_value=(manager, '/bin/' + manager))
            server.text = Mock(return_value=(0, output.replace('valkey', 'other-valkey'), ''))
            self.assertFalse(server.valkey_install())
            server.start_job.assert_not_called()
            server.text.return_value = (0, output, '')
            self.assertTrue(server.valkey_install())
            server.start_job.assert_called_once()
            server.start_job.reset_mock()

    def test_valkey_stopped(self):
        server = self.valkey()
        server.valkey_probe.return_value = 'absent'
        server.tool.side_effect = lambda name: '/usr/bin/' + name if name in ('apt-get', 'systemctl', 'valkey-server') else None
        server.text = Mock(return_value=(0, '', ''))
        (self.root / 'run/systemd/system').mkdir(parents=True)
        folder = self.root / 'etc/valkey'
        folder.mkdir()
        config = folder / 'valkey.conf'
        request = dict(op='valkeyConnect', port=6379, denied=False)
        for option in ('bind 0.0.0.0', 'port 6399', 'protected-mode no', 'include other.conf', 'bind ::'):
            config.write_text('bind 127.0.0.1\nprotected-mode yes\n' + option + '\n')
            self.assertEqual(server.valkey_request(request)['status'], 'failed')
        server.text.assert_not_called()
        config.write_text('bind 127.0.0.1 -::1\nprotected-mode yes\nport 6379\n')
        server.valkey_probe.side_effect = ['absent', 'ready']
        self.assertEqual(server.valkey_request(request)['status'], 'ready')
        server.text.assert_called_once_with(['/usr/bin/systemctl', 'start', 'valkey-server.service'], timeout=20)
        self.runtime.reload.assert_not_called()
        server.start_job.assert_not_called()

    def test_valkey_public_or_unrelated(self):
        server = self.valkey()
        server.valkey_local.return_value = False
        request = dict(op='valkeyConnect', port=6390, denied=True)
        self.assertEqual(server.valkey_request(request)['status'], 'blocked')
        server.valkey_local.return_value = True
        server.tool.return_value = '/bin/ss'
        server.text = Mock(return_value=(0, 'LISTEN 0 128 127.0.0.1:6390 users:(("other",pid=99,fd=5))', ''))
        self.assertEqual(server.valkey_request(request)['status'], 'blocked')
        server.start_job.assert_not_called()
        self.runtime.reload.assert_not_called()

    def test_only_ssh_account_and_selected_port(self):
        before = self.runtime.sshd()
        self.pg.ssh_forwarding(5433)
        self.assertEqual(self.runtime.sshd(),dict(before,allowtcpforwarding='local',permitopen='127.0.0.1:5433'))
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.pg.text.assert_called_once_with(['/usr/bin/pg_isready','-q','-h','127.0.0.1','-p','5433','-t','3'],5)
        original = self.config.stat()
        self.pg.ssh_forwarding(5433)
        self.assertEqual(original.st_ino,self.config.stat().st_ino)
        self.runtime.reload.assert_called_once_with()
        with patch.dict(self.runtime.login, user='nito_other'):
            self.assertEqual(self.runtime.sshd(),before)

    def test_unchanged(self):
        for rule in ('AllowTcpForwarding local', 'AllowTcpForwarding yes', 'DisableForwarding yes',
                     'PermitOpen none', 'PermitOpen localhost:1234', 'ForceCommand internal-sftp',
                     'Match User %s\n    AllowTcpForwarding no' % self.user):
            with self.subTest(rule=rule):
                original = self.header+rule+'\nAllowTcpForwarding no\n'
                self.config.write_text(original)
                self.pg.ssh_forwarding(5432)
                self.assertEqual(self.config.read_text(), original)
        self.runtime.reload.assert_not_called()

    def test_service_not_ready(self):
        self.pg.text.return_value = (2,'','')
        self.pg.ssh_forwarding(5432)
        self.runtime.reload.assert_not_called()
        self.assertEqual(self.config.read_text(),self.header+'AllowTcpForwarding no\n')

    def test_included_policy_and_existing_password_block(self):
        rules = self.config.parent/'sshd_config.d'
        rules.mkdir()
        path = rules/'50-hardening.conf'
        path.write_text('AllowTcpForwarding no\n')
        self.config.write_text(self.header+'Include %s/*.conf\n\nMatch User %s\n    PasswordAuthentication yes\n' % (rules,self.user))
        before = self.runtime.sshd()
        self.pg.ssh_forwarding(5432)
        self.assertEqual(self.runtime.sshd(),dict(before,allowtcpforwarding='local',permitopen='127.0.0.1:5432'))
        self.assertNotIn('PasswordAuthentication yes', self.runtime.without(self.config.read_text(),'yes\n'))
        self.assertEqual(path.read_text(),'AllowTcpForwarding no\n')

    def test_invalid_candidate_or_reload(self):
        original = self.config.read_bytes()
        with patch.object(self.runtime,'candidate',side_effect=self.ssh.Error('invalid')):
            self.pg.ssh_forwarding(5432)
        self.runtime.reload.assert_not_called()
        self.assertEqual(self.config.read_bytes(),original)
        self.runtime.reload.side_effect = [self.ssh.Error('reload'),None]
        self.pg.ssh_forwarding(5432)
        self.assertEqual(self.runtime.reload.call_count,2)
        self.assertEqual(self.config.read_bytes(),original)
        self.assertEqual(self.config.stat().st_mode & 0o777,0o640)

    def test_systemd_socket(self):
        self.ssh.owned_listeners = lambda pid,peer: {42}
        self.pg.tool = lambda name: '/usr/bin/'+name
        self.pg.text.side_effect = [(0,'',''),(0,'0',''),(0,'1234\n',''),(0,'','')]
        self.pg.ssh_forwarding(5432)
        self.pg.text.assert_called_with(['/usr/bin/systemctl','reload','sshd.service'],10)
        self.runtime.reload.assert_not_called()
        self.assertEqual(self.runtime.sshd()['permitopen'],'127.0.0.1:5432')

    def test_unknown_socket_owner(self):
        self.ssh.owned_listeners = lambda pid,peer: {42}
        self.pg.tool = lambda name: '/usr/bin/'+name
        self.pg.text.side_effect = [(0,'',''),(0,'6543',''),(0,'0','')]
        self.pg.ssh_forwarding(5432)
        self.runtime.reload.assert_not_called()
        self.assertEqual(self.config.read_text(),self.header+'AllowTcpForwarding no\n')

    def test_remote_and_ipv6(self):
        self.pg.client = module['ipaddress'].ip_address('2001:db8::1')
        self.pg.login['server'] = '2001:db8::2'
        self.config.write_text(self.header+'AllowTcpForwarding remote\n')
        self.pg.ssh_forwarding(5432)
        self.assertEqual(self.ssh.Runtime.call_args.args[0]['connection'],
                         dict(client='2001:db8::1',server='2001:db8::2',server_port=22))
        self.assertEqual(self.runtime.sshd()['allowtcpforwarding'],'yes')
        self.assertEqual(self.runtime.sshd()['permitopen'],'127.0.0.1:5432')

if __name__ == '__main__':
    unittest.main()
