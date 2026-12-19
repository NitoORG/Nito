import importlib.util
import os
import stat
import fcntl
import pathlib
import shutil
import shlex
import hashlib
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('server_system_remote', ROOT / 'src/server_system_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)
SERVICES = types.ModuleType('server_services_remote')
SERVICES.__name__ = 'nito_system'
exec(compile((ROOT / 'src/server_system_remote.py').read_text(), str(ROOT / 'src/server_system_remote.py'), 'exec'), SERVICES.__dict__)
SERVICES.__name__ = 'server_services_remote'
exec(compile((ROOT / 'src/server_services_remote.py').read_text(), str(ROOT / 'src/server_services_remote.py'), 'exec'), SERVICES.__dict__)

APT = ('Reading package lists...\nBuilding dependency tree...\nThe following packages will be upgraded:\n  bash openssl\n'
       'Inst openssl [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.16 Ubuntu:22.04/jammy-security [amd64])\n'
       'Inst bash [5.1-6ubuntu1] (5.1-6ubuntu1.1 Ubuntu:22.04/jammy-updates [amd64])\n'
       'Inst linux-image-5.15.0-107-generic (5.15.0-107.117 Ubuntu:22.04/jammy-updates [amd64])\nConf bash (5.1 Ubuntu [amd64])\n')
DNF = ('\nkernel.x86_64                 5.14.0-427.16.1.el9_4        baseos\nopenssl-libs.x86_64   1:3.0.7-27.el9   baseos\n'
       'Obsoleting Packages\ngrub2-tools.x86_64   1:2.06-80.el9   baseos\n    grub2-tools.x86_64   1:2.06-70.el9   @baseos\n')
ZYPPER = ('Loading repository data...\nReading installed packages...\nS | Repository | Name | Current Version | Available Version | Arch\n'
          '--+------------+------+-----------------+-------------------+-------\nv | Main Update | curl | 8.0.1-1.1 | 8.0.1-2.1 | x86_64\n')
UNITS = ('cron.service loaded active running Regular background program processing daemon\n'
         'nginx.service loaded failed failed A high performance web server\n'
         'ssh.service loaded active running OpenBSD Secure Shell server\n'
         'apt-daily.service loaded inactive dead Daily apt download activities\n'
         'gone.service not-found inactive dead gone.service\n'
         'setup.service loaded active exited One time setup\n')
UNIT_FILES = ('cron.service enabled enabled\nnginx.service disabled enabled\nssh.service enabled enabled\napt-daily.service static -\n'
              'getty@.service enabled enabled\nrsync.service disabled enabled\n')

class Server:
    def __init__(self, folder, tools, port=22, client='198.51.100.7', module=REMOTE):
        self.root = pathlib.Path(folder)
        self.calls, self.answers = [], {}
        (self.root / 'bin').mkdir()
        for tool in tools:
            (self.root / 'bin' / tool).write_text('')
        for name in ('etc', 'var/log', 'var/lib', 'usr/lib', 'run'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.system = module.System({'uid': 1000, 'user': 'admin1', 'port': port, 'client': client}, root=str(self.root), run=self.run,
                                    trusted=lambda path: path, programs=(str(self.root / 'bin'),), owner=os.getuid())

    def answer(self, words, output='', code=0, error=''):
        self.answers[words] = (code, output.encode(), error.encode())

    def run(self, arguments, data=None, timeout=20):
        words = ' '.join([os.path.basename(arguments[0])] + list(arguments[1:]))
        self.calls.append(words)
        for key in sorted(self.answers, key=len, reverse=True):
            if words.startswith(key):
                return self.answers[key]
        return 0, b'', b''

    def changes(self):
        return [call for call in self.calls if not any(word in call for word in (' status', 'show added', '--list', '--state', '--get-default',
                                                                                 'list-unit', 'list-timers', 'systemctl show ', '-s ', 'check-update', 'list ruleset', ' -S', '--get-target', '--get-policies', '--get-zones'))]

class SystemTests(unittest.TestCase):
    def server(self, tools, port=22, client='198.51.100.7', module=REMOTE):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Server(folder.name, tools, port, client, module)

    def refused(self, call, code):
        with self.assertRaises((REMOTE.Error, SERVICES.Error)) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_apt_lists_updates_with_security_first_and_reports_reboot(self):
        server = self.server(['apt-get'])
        server.answer('apt-get -s', APT)
        (server.root / 'run/reboot-required').write_text('')
        (server.root / 'run/reboot-required.pkgs').write_text('linux-image-6.8.0-45-generic\nlibc6\nlibc6\n')
        state = server.system.handle({'op': 'inspect', 'topic': 'updates'})
        self.assertEqual(state['reboot_packages'], ['linux-image-6.8.0-45-generic', 'libc6'])
        container = self.server(['apt-get'])
        (container.root / 'usr/lib/modules/0.0.0-other').mkdir(parents=True)
        self.assertEqual((container.system.updates_state()['reboot'], container.system.updates_state()['reboot_packages']), (False, []))
        arch = self.server(['pacman'])
        (arch.root / 'usr/lib/modules/0.0.0-other').mkdir(parents=True)
        self.assertTrue(arch.system.updates_state()['reboot'])
        self.assertEqual([item['name'] for item in state['packages']], ['openssl', 'bash', 'linux-image-5.15.0-107-generic'])
        self.assertEqual((state['manager'], state['count'], state['security'], state['reboot'], state['can_check']), ('apt', 3, 1, True, True))
        self.assertEqual(state['packages'][0]['installed'], '3.0.2-0ubuntu1.15')
        self.assertEqual(state['packages'][2]['installed'], '')
        self.assertEqual(len(state['snapshot']), 64)

    def test_a_package_manager_that_does_not_work_is_reported_before_anything_else(self):
        server = self.server(['apt-get'])
        server.answer('apt-get -s', '', 100, "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'")
        error = self.refused(lambda: server.system.handle({'op': 'inspect', 'topic': 'updates'}), 'unsupported')
        self.assertIn('dpkg was interrupted', error.detail)
        self.refused(lambda: self.server([]).system.handle({'op': 'inspect', 'topic': 'updates'}), 'unsupported')

    def test_dnf_zypper_and_pacman_lists(self):
        server = self.server(['dnf', 'rpm'])
        server.answer('dnf -C -q check-update', DNF, 100)
        server.answer('dnf -C -q check-update --security', '\nopenssl-libs.x86_64   1:3.0.7-27.el9   baseos\n', 100)
        server.answer('rpm -q', 'kernel.x86_64\t5.14.0-362.el9\nopenssl-libs.x86_64\t1:3.0.7-25.el9\n')
        server.answer('dnf -C -q needs-restarting', '', 1)
        state = server.system.updates_state()
        self.assertEqual([(item['name'], item['installed'], item['security']) for item in state['packages']],
                         [('openssl-libs.x86_64', '1:3.0.7-25.el9', True), ('kernel.x86_64', '5.14.0-362.el9', False)])
        self.assertEqual((state['security'], state['reboot']), (1, True))
        server = self.server(['zypper'])
        server.answer('zypper --non-interactive --no-refresh list-updates', ZYPPER)
        state = server.system.updates_state()
        self.assertEqual((state['packages'][0]['name'], state['packages'][0]['available'], state['security']), ('curl', '8.0.1-2.1', -1))
        server = self.server(['pacman'])
        server.answer('pacman -Qu', 'linux 6.9.1.arch1-1 -> 6.9.2.arch1-1\nvim 9.1-1 -> 9.1-2 [ignored]\n')
        state = server.system.updates_state()
        self.assertEqual((state['count'], state['can_check'], state['packages'][0]['installed']), (2, False, '6.9.1.arch1-1'))

    def test_more_package_managers(self):
        server = self.server(['apk'])
        server.answer('apk upgrade --simulate', '(1/3) Upgrading musl (1.2.4-r1 -> 1.2.4-r2)\n(2/3) Installing libfoo (1.0-r0)\n(3/3) Upgrading busybox (1.36.1-r2 -> 1.36.1-r5)\nOK: 8 MiB in 15 packages\n')
        state = server.system.updates_state()
        self.assertEqual([(item['name'], item['installed'], item['available']) for item in state['packages']],
                         [('busybox', '1.36.1-r2', '1.36.1-r5'), ('libfoo', '', '1.0-r0'), ('musl', '1.2.4-r1', '1.2.4-r2')])
        self.assertEqual((state['manager'], state['can_check'], server.system.job_commands('apk', 'apk')['install'][-1]), ('apk', True, 'upgrade'))
        server = self.server(['xbps-install'])
        server.answer('xbps-install -un', 'bash-5.2.21_1 update x86_64 https://repo-default.voidlinux.org/current 1234 5678\nlinux6.6-6.6.30_1 install x86_64 https://repo 1 2\n')
        state = server.system.updates_state()
        self.assertEqual([(item['name'], item['available']) for item in state['packages']], [('bash', '5.2.21_1'), ('linux6.6', '6.6.30_1')])
        server = self.server(['emerge'])
        server.answer('emerge --pretend', 'These are the packages that would be merged, in order:\n\n[ebuild     U  ] sys-apps/portage-3.0.61::gentoo [3.0.59::gentoo] USE="ipc"\n'
                      '[ebuild  N     ] dev-libs/libfoo-1.2.3-r1  USE="-doc"\n[ebuild  NS    ] sys-kernel/gentoo-sources-6.6.30 [6.6.21]\n\nTotal: 3 packages\n')
        state = server.system.updates_state()
        self.assertEqual([(item['name'], item['installed'], item['available']) for item in state['packages']],
                         [('dev-libs/libfoo', '', '1.2.3-r1'), ('sys-apps/portage', '3.0.59', '3.0.61'), ('sys-kernel/gentoo-sources', '6.6.21', '6.6.30')])
        server = self.server(['swupd'])
        server.answer('swupd check-update', 'Current OS version: 39000\nLatest server version: 39100\nThere is a new OS version available: 39100\n')
        state = server.system.updates_state()
        self.assertEqual((state['packages'][0]['installed'], state['packages'][0]['available'], state['can_check']), ('39000', '39100', False))
        server.answer('swupd check-update', 'Current OS version: 39100\nLatest server version: 39100\nThere are no updates available\n', 1)
        self.assertEqual(server.system.updates_state()['count'], 0)
        for tool, listing in (('tdnf', 'tdnf -q check-update'), ('microdnf', 'microdnf check-update')):
            server = self.server([tool, 'rpm'])
            server.answer(listing, 'openssl-libs.x86_64   3.0.7-27.ph5   photon-updates\n', 100)
            server.answer('rpm -q', '1700000000 6.1.0-1.x86_64\n')
            state = server.system.updates_state()
            self.assertEqual((state['manager'], state['count'], state['security'], state['packages'][0]['name']), (tool, 1, -1, 'openssl-libs.x86_64'))
            self.assertEqual(server.system.job_commands(tool, tool)['install'][-1], 'update' if tool == 'tdnf' else 'upgrade')

    def test_image_based_systems_and_the_choice_of_package_manager(self):
        server = self.server(['rpm-ostree', 'dnf'])
        (server.root / 'run/ostree-booted').write_text('')
        server.answer('rpm-ostree upgrade --preview', 'AvailableUpdate:\n        Version: 41.20261119.0 (2026-11-19T00:00:00Z)\n       Upgraded: bash 5.2.26-3.fc41 -> 5.2.32-1.fc41\n'
                      '  bash 5.2.26-3.fc41 -> 5.2.32-1.fc41\n  openssl 3.2.1-2.fc41 -> 3.2.2-1.fc41\n')
        server.answer('rpm-ostree status', 'State: idle\nDeployments:\n  fedora:fedora/41/x86_64/coreos\n    Version: 41.20261119.0\n\u25cf fedora:fedora/41/x86_64/coreos\n    Version: 41.20261101.0\n')
        state = server.system.updates_state()
        self.assertEqual((state['manager'], [item['name'] for item in state['packages']], state['reboot'], state['can_check']), ('rpm-ostree', ['bash', 'openssl'], True, False))
        self.assertEqual(server.system.job_commands('rpm-ostree', 'rpm-ostree'), {'install': ['rpm-ostree', 'upgrade']})
        server.answer('rpm-ostree upgrade --preview', 'AvailableUpdate:\n        Version: 41.20261119.0 (2026-11-19T00:00:00Z)\n           Diff: 12 upgraded\n')
        server.answer('rpm-ostree status', 'State: idle\nDeployments:\n\u25cf fedora:fedora/41/x86_64/coreos\n    Version: 41.20261101.0\n')
        state = server.system.updates_state()
        self.assertEqual((state['packages'][0]['name'], state['packages'][0]['available'], state['reboot']), ('system image', '41.20261119.0', False))
        both = self.server(['apt-get', 'dnf'])
        (both.root / 'etc/os-release').write_text('ID=rocky\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="Rocky Linux 9.4"\n')
        self.assertEqual(both.system.manager()[0], 'dnf')
        (both.root / 'etc/os-release').write_text('ID=linuxmint\nID_LIKE="ubuntu debian"\n')
        self.assertEqual(both.system.manager()[0], 'apt')
        (both.root / 'etc/os-release').write_text('ID=unknown\n')
        self.assertEqual(both.system.manager()[0], 'apt')
        micro = self.server(['zypper', 'transactional-update'])
        self.assertEqual(micro.system.job_commands('zypper', 'zypper')['install'], [str(micro.root / 'bin/transactional-update'), '--non-interactive', 'up'])
        rolling = self.server(['zypper'])
        (rolling.root / 'etc/os-release').write_text('ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n')
        self.assertEqual((rolling.system.manager()[0], rolling.system.job_commands('zypper', 'zypper')['install'][-1]), ('zypper', 'dup'))
        old = self.server(['apt-get'])
        old.answer('apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade', '', 100, 'E: Command line option --with-new-pkgs is not understood')
        old.answer('apt-get -s -o Debug::NoLocking=true upgrade', APT)
        self.assertEqual(old.system.updates_state()['count'], 3)
        self.assertNotIn('--with-new-pkgs', old.system.job_commands('apt', 'apt-get')['install'])
        kernel = self.server(['yum', 'rpm'])
        kernel.answer('yum -C -q check-update', '', 0)
        kernel.answer('rpm -q --qf %{INSTALLTIME}', '1700000000 3.10.0-1160.el7.x86_64\n1790000000 3.10.0-9999.el7.x86_64\n')
        self.assertTrue(kernel.system.updates_state()['reboot'])
        kernel.answer('rpm -q --qf %{INSTALLTIME}', '1700000000 ' + os.uname().release + '\n')
        self.assertFalse(kernel.system.updates_state()['reboot'])

    def test_image_packages(self):
        server = self.server(['zypper', 'dnf', 'transactional-update'])
        (server.root / 'etc/os-release').write_text('ID=opensuse-microos\nID_LIKE="suse opensuse"\n')
        self.assertIsNone(server.system.firewall_package())
        self.assertEqual(server.system.manager()[0], 'zypper')
        self.assertTrue(server.system.job_commands(*server.system.manager())['install'][0].endswith('transactional-update'))
        (server.root / 'run/ostree-booted').touch()
        self.refused(server.system.manager, 'unsupported')
        self.assertIsNone(server.system.firewall_package())

    def test_install_is_tested_first_and_runs_as_a_job(self):
        server = self.server(['apt-get', 'sh'])
        server.answer('apt-get -s', APT)
        started = []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        state = server.system.updates_state()
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': 'x' * 64, 'action': {'kind': 'install'}}), 'changed')
        self.assertEqual(started, [])
        server.system.manager_busy = lambda name: 'apt-get (4242)'
        server.answer('apt-get --version', 'apt 1.8.2 (amd64)\n')
        error = self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}}), 'refused')
        self.assertEqual((error.detail, started), ('apt-get (4242)', []))
        server.answer('apt-get --version', 'apt 2.6.1 (amd64)\n')
        server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}})
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0][0][3:7], [str(server.root / 'bin/apt-get'), '-y', '-o', 'DPkg::Lock::Timeout=600'])
        self.assertEqual(server.system.job_commands('apt', 'apt-get')['check'], ['apt-get', '-o', 'DPkg::Lock::Timeout=600', 'update'])
        server.system.manager_busy = lambda name: ''
        folder = server.root / 'run/nito-system'
        (folder / 'pid').write_text('$\n')
        (folder / 'log').write_text('Unpacking php8.4-cli\n')
        self.assertEqual((server.system.updates_state()['job']['running'], server.system.updates_state()['job']['exit']), (False, -1))
        server.system.manager_busy = lambda name: 'dpkg (77)'
        job = server.system.updates_state()['job']
        self.assertEqual((job['running'], job['exit'], job['log']), (True, None, 'Unpacking php8.4-cli'))
        old = time.time() - REMOTE.APT_WAIT_SECONDS - 1
        os.utime(folder / 'kind', (old, old))
        self.assertFalse(server.system.updates_state()['job']['running'])
        server.system.manager_busy = lambda name: ''
        self.assertEqual(server.system.waits('pacman', 'pacman'), False)
        self.assertEqual(server.system.job_commands('apk', 'apk')['install'], ['apk', '--wait', '3600', 'upgrade'])
        self.assertEqual(started[0][0][1:3], [str(server.root / 'run/nito-system/run.sh'), str(server.root / 'run/nito-system')])
        self.assertEqual(started[0][0][-6:], ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', '--with-new-pkgs', 'upgrade'])
        self.assertEqual(started[0][1]['DEBIAN_FRONTEND'], 'noninteractive')
        empty = self.server(['apt-get', 'sh'])
        empty.answer('apt-get -s', '0 upgraded.\n')
        state = empty.system.updates_state()
        self.refused(lambda: empty.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}}), 'unsupported')

    def test_a_real_job_is_followed_until_it_ends(self):
        server = self.server(['apt-get'])
        os.symlink('/bin/sh', server.root / 'bin/sh')
        server.system.start_job('check', ['/bin/sh', '-c', 'echo fetched; exit 3'])
        for _ in range(100):
            job = server.system.job()
            if job and not job['running'] and job['exit'] is not None:
                break
            time.sleep(0.05)
        self.assertEqual((job['kind'], job['running'], job['exit'], job['log']), ('check', False, 3, 'fetched'))
        server.answer('apt-get -s', APT)
        self.assertEqual(server.system.updates_state()['job']['exit'], 3)
        server.system.start_job('security', ['/bin/sh', '-c', 'echo patched; exit 0'])
        for _ in range(100):
            job = server.system.job()
            if job and job['kind'] == 'security' and not job['running'] and job['exit'] is not None:
                break
            time.sleep(0.05)
        self.assertEqual((job['kind'], job['running'], job['exit'], job['log']), ('security', False, 0, 'patched'))
        (server.root / 'run/nito-system').chmod(0o755)
        self.refused(server.system.job, 'uncertain')

    def test_a_job_started_through_systemd_survives_its_argument_rewriting(self):
        import subprocess
        server = self.server(['apt-get', 'systemd-run', 'systemctl'])
        os.symlink('/bin/sh', server.root / 'bin/sh')
        (server.root / 'run/systemd/system').mkdir(parents=True)
        units = []
        original = server.run

        def run(arguments, data=None, timeout=20):
            if os.path.basename(arguments[0]) == 'systemd-run':
                rest = list(arguments[1:])
                self.assertEqual(rest[:3], ['--quiet', '--collect', '--unit'])
                units.append(rest[3])
                rest = [word for word in rest[4:] if not word.startswith('--setenv=')]
                self.assertFalse(any('$' in word or '%' in word for word in rest), rest)
                process = subprocess.Popen([word.replace('$$', '$') for word in rest], stdin=subprocess.DEVNULL, start_new_session=True)
                self.addCleanup(process.wait, timeout=5)
                return 0, b'', b''
            if os.path.basename(arguments[0]) == 'systemctl' and arguments[1] == 'is-active':
                return (0 if server.active else 3), b'', b''
            return original(arguments, data, timeout)
        server.system.run = run
        server.active = True
        server.system.start_job('install', ['/bin/sh', '-c', 'echo unpacking; sleep 0.4; exit 0'])
        folder = server.root / 'run/nito-system'
        for _ in range(100):
            if (folder / 'pid').exists():
                break
            time.sleep(0.02)
        job = server.system.job()
        self.assertTrue((folder / 'pid').read_text().strip().isdigit())
        self.assertEqual(((folder / 'unit').read_text().strip(), job['running'], job['exit']), (units[0], True, None))
        (folder / 'pid').write_text('$\n')
        self.assertEqual((server.system.job()['running'], server.system.job()['exit']), (True, None))
        for _ in range(100):
            if (folder / 'exit').exists():
                break
            time.sleep(0.05)
        server.active = False
        job = server.system.job()
        self.assertEqual((job['running'], job['exit'], job['log']), (False, 0, 'unpacking'))
        with self.assertRaises(REMOTE.Error):
            server.system.start_job('install', ['/bin/sh', '-c', 'echo $HOME'])

    def test_ufw_rules_and_the_guard_on_the_ssh_port(self):
        server = self.server(['ufw'], port=2222)
        server.answer('ufw status', 'Status: active\n')
        server.answer('ufw show added', "Added user rules (see 'ufw status' for running firewall):\nufw allow 2222/tcp\nufw allow 80/tcp\nufw allow from 10.0.0.0/8 to any port 5432 proto tcp\n")
        state = server.system.firewall_state()
        self.assertEqual((state['kind'], state['active'], state['editable'], state['port']), ('ufw', True, True, 2222))
        self.assertEqual([(rule['text'], rule['removable']) for rule in state['rules']],
                         [('allow 2222/tcp', False), ('allow 80/tcp', True), ('allow from 10.0.0.0/8 to any port 5432 proto tcp', True)])
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'allow 2222/tcp'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'allow 81/tcp'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '0', 'protocol': 'tcp'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '80', 'protocol': 'tcp', 'from': '10.0.0.1; reboot'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, snapshot='0' * 64, action={'kind': 'add', 'port': '80', 'protocol': 'tcp'})), 'changed')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'allow 80/tcp'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '8000:8100', 'protocol': 'udp'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '443', 'protocol': 'tcp', 'from': '192.168.1.7'}))
        server.system.handle(dict(request, action={'kind': 'disable'}))
        self.assertEqual(server.changes(), ['ufw --force delete allow 80/tcp', 'ufw allow 8000:8100/udp',
                                            'ufw allow from 192.168.1.7 to any port 443 proto tcp', 'ufw disable'])

    def test_a_rule_for_another_source_does_not_keep_the_ssh_port_open(self):
        server = self.server(['ufw'], port=22, client='198.51.100.7')
        server.answer('ufw status', 'Status: active\n')
        server.answer('ufw show added', 'ufw allow 22/tcp\nufw allow from 10.0.0.0/8 to any port 22 proto tcp\n')
        state = server.system.firewall_state()
        self.assertEqual([rule['removable'] for rule in state['rules']], [False, True])
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'allow 22/tcp'})), 'blocked')
        self.assertEqual(server.changes(), [])
        inside = self.server(['ufw'], port=22, client='10.1.2.3')
        inside.answer('ufw status', 'Status: active\n')
        inside.answer('ufw show added', 'ufw allow 22/tcp\nufw allow from 10.0.0.0/8 to any port 22 proto tcp\n')
        state = inside.system.firewall_state()
        self.assertEqual([rule['removable'] for rule in state['rules']], [True, True])
        inside.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'delete', 'rule': 'allow 22/tcp'}})
        self.assertEqual(inside.changes(), ['ufw --force delete allow 22/tcp'])
        system = self.server(['ufw'], port=22, client='2001:db8::5').system
        for rule, expected in (('allow from 2001:db8::/32 to any port 22', True), ('allow from 2001:db9::/32 to any port 22', False),
                               ('allow from 2001:db8::5', True), ('allow from 10.0.0.0/8', False), ('allow from any to any port 22 proto tcp', True),
                               ('allow out 22/tcp', False), ('allow in 22/tcp', True), ('deny 22/tcp', False), ('allow 22/udp', False),
                               ('allow from 2001:db8::/32 to any port 22 proto udp', False), ('allow from bad-address to any port 22', False)):
            self.assertEqual(system.covers('ufw', rule), expected, rule)
        self.assertTrue(self.server(['ufw'], client='::ffff:10.1.2.3').system.covers('ufw', 'allow from 10.0.0.0/8 to any port 22'))
        self.assertFalse(self.server(['ufw'], client='').system.covers('ufw', 'allow from 10.0.0.0/8 to any port 22'))
        self.assertTrue(self.server(['ufw'], client='').system.covers('ufw', 'allow 22/tcp'))
        rich = 'rich rule family="ipv4" source address="10.0.0.0/8" port port="22" protocol="tcp" accept'
        self.assertFalse(self.server([], client='198.51.100.7').system.covers('firewalld', rich))
        self.assertTrue(self.server([], client='10.9.9.9').system.covers('firewalld', rich))
        self.assertFalse(self.server([], client='10.9.9.9').system.covers('firewalld', rich.replace('source address', 'source NOT address')))
        eth0 = self.server(['ufw', 'ip'], port=22, client='198.51.100.7')
        eth0.system.login['server'] = '10.0.0.5'
        eth0.answer('ip -o route get 198.51.100.7', '198.51.100.7 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0 \\    cache\n')
        eth0.answer('ufw status', 'Status: active\n')
        eth0.answer('ufw show added', 'ufw allow 22/tcp\nufw allow in on eth1 to any port 22 proto tcp\n')
        state = eth0.system.firewall_state()
        self.assertEqual([rule['removable'] for rule in state['rules']], [False, True])
        self.refused(lambda: eth0.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                 'action': {'kind': 'delete', 'rule': 'allow 22/tcp'}}), 'blocked')
        self.assertEqual([call for call in eth0.changes() if not call.startswith('ip ')], [])
        for rule, expected in (('allow in on eth0 to any port 22 proto tcp', True), ('allow in on eth1 to any port 22 proto tcp', False),
                               ('allow to 10.0.0.5 port 22 proto tcp', True), ('allow to 10.0.0.0/24 port 22', True),
                               ('allow to 10.0.0.6 port 22 proto tcp', False), ('allow to 2001:db8::1 port 22', False)):
            self.assertEqual(eth0.system.covers('ufw', rule), expected, rule)
        unknown = self.server(['ufw'], port=22, client='198.51.100.7').system
        self.assertFalse(unknown.covers('ufw', 'allow in on eth0 to any port 22 proto tcp'))
        self.assertFalse(unknown.covers('ufw', 'allow to 10.0.0.5 port 22 proto tcp'))
        self.assertTrue(unknown.covers('ufw', 'allow to any port 22 proto tcp'))
        self.assertFalse(self.server([], client='2001:db8::5').system.covers('firewalld', 'rich rule family="ipv4" port port="22" protocol="tcp" accept'))
        self.assertTrue(self.server([], client='2001:db8::5').system.covers('firewalld', 'rich rule family="ipv6" port port="22" protocol="tcp" accept'))
        self.assertFalse(eth0.system.covers('firewalld', 'rich rule family="ipv4" destination address="10.0.0.6" port port="22" protocol="tcp" accept'))
        self.assertTrue(eth0.system.covers('firewalld', 'rich rule family="ipv4" destination address="10.0.0.5" port port="22" protocol="tcp" accept'))
        second = self.server(['ufw', 'ip'], port=22, client='198.51.100.7')
        second.system.login['server'] = '192.0.2.11'
        second.answer('ip -o route get 198.51.100.7', '198.51.100.7 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0 \\    cache\n')
        second.answer('ufw status', 'Status: active\n')
        second.answer('ufw show added', 'ufw allow to 192.0.2.10 port 22 proto tcp\nufw allow to 192.0.2.11 port 22 proto tcp\n')
        state = second.system.firewall_state()
        self.assertEqual([rule['removable'] for rule in state['rules']], [True, False])
        self.refused(lambda: second.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                   'action': {'kind': 'delete', 'rule': 'allow to 192.0.2.11 port 22 proto tcp'}}), 'blocked')
        self.assertFalse(self.server(['ip'], client='198.51.100.7').system.covers('ufw', 'allow to 192.0.2.10 port 22 proto tcp'))
        esp = self.server(['ufw'], port=22, client='198.51.100.7')
        esp.answer('ufw status', 'Status: active\n')
        esp.answer('ufw show added', 'ufw allow 22/tcp\nufw allow from 198.51.100.7 proto esp\nufw allow \'Nginx Full\'\n')
        state = esp.system.firewall_state()
        self.assertEqual([rule['removable'] for rule in state['rules']], [False, True, True])
        system = esp.system
        for rule, expected in (('allow from 198.51.100.7 proto esp', False), ('allow from 198.51.100.7 proto gre', False),
                               ('allow from 198.51.100.7 proto tcp', True), ('allow from 198.51.100.7', True),
                               ("allow 'Nginx Full'", False), ('allow from 198.51.100.7 to any app Nginx', False),
                               ('allow from 198.51.100.7 to any app OpenSSH', True), ('allow from 198.51.100.7 app OpenSSH', False),
                               ('allow OpenSSH', True), ('allow 22/esp', False)):
            self.assertEqual(system.covers('ufw', rule), expected, rule)
        for rule, expected in (('rich rule family="ipv4" source-port port="22" protocol="tcp" accept', False),
                               ('rich rule family="ipv4" forward-port port="22" protocol="tcp" to-port="2222"', False),
                               ('rich rule family="ipv4" port port="22" protocol="tcp" reject', False),
                               ('rich rule family="ipv4" port port="20-30" protocol="tcp" accept', True),
                               ('rich rule family="ipv4" service name="ssh" accept', True),
                               ('rich rule family="ipv4" port port="22" protocol="udp" accept', False)):
            self.assertEqual(system.covers('firewalld', rule), expected, rule)
        outside = self.server(['ufw'], port=22, client='198.51.100.7')
        outside.answer('ufw status', 'Status: inactive\n')
        outside.answer('ufw show added', 'ufw allow from 10.0.0.0/8 to any port 22 proto tcp\n')
        state = outside.system.firewall_state()
        outside.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}})
        self.assertEqual(outside.changes(), ['ufw allow 22/tcp', 'ufw --force enable'])

    def test_turning_ufw_on_opens_the_ssh_port_first(self):
        server = self.server(['ufw'], port=2222)
        server.answer('ufw status', 'Status: inactive\n')
        server.answer('ufw show added', 'Added user rules:\n(None)\n')
        state = server.system.firewall_state()
        self.assertEqual((state['active'], state['rules']), (False, []))
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}})
        self.assertEqual(server.changes(), ['ufw allow 2222/tcp', 'ufw --force enable'])
        covered = self.server(['ufw'], port=22)
        covered.answer('ufw status', 'Status: inactive\n')
        covered.answer('ufw show added', 'ufw limit OpenSSH\n')
        state = covered.system.firewall_state()
        covered.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}})
        self.assertEqual(covered.changes(), ['ufw --force enable'])
        unknown = self.server(['ufw'], port=0)
        unknown.answer('ufw status', 'Status: inactive\n')
        state = unknown.system.firewall_state()
        self.refused(lambda: unknown.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}}), 'uncertain')
        self.assertEqual(unknown.changes(), [])
        refusing = self.server(['ufw'], port=22)
        refusing.answer('ufw status', 'Status: inactive\n')
        refusing.answer('ufw allow', '', 1, 'ERROR: problem running iptables')
        state = refusing.system.firewall_state()
        error = self.refused(lambda: refusing.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}}), 'refused')
        self.assertIn('problem running iptables', error.detail)
        self.assertNotIn('ufw --force enable', refusing.calls)

    def test_firewalld_running_and_stopped(self):
        server = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        server.answer('firewall-cmd --state', 'running\n')
        server.answer('firewall-cmd --permanent --list-services', 'dhcpv6-client ssh\n')
        server.answer('firewall-cmd --permanent --list-ports', '8080/tcp 5000-5010/udp\n')
        server.answer('firewall-cmd --permanent --list-rich-rules', 'rule family="ipv4" source address="10.0.0.5" port port="3306" protocol="tcp" accept\n')
        server.answer('firewall-cmd --get-default-zone', 'public\n')
        state = server.system.firewall_state()
        self.assertEqual((state['kind'], state['zone'], state['active']), ('firewalld', 'public', True))
        self.assertEqual([rule['removable'] for rule in state['rules']], [True, False, True, True, True])
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'service ssh'})), 'blocked')
        server.system.handle(dict(request, action={'kind': 'add', 'port': '9000-9010', 'protocol': 'tcp'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '25', 'protocol': 'tcp', 'from': '2001:db8::/32'}))
        server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'port 8080/tcp'}))
        self.assertEqual(server.changes(), [
            'firewall-cmd --add-port=9000-9010/tcp', 'firewall-cmd --permanent --add-port=9000-9010/tcp',
            'firewall-cmd --add-rich-rule=rule family="ipv6" source address="2001:db8::/32" port port="25" protocol="tcp" accept',
            'firewall-cmd --permanent --add-rich-rule=rule family="ipv6" source address="2001:db8::/32" port port="25" protocol="tcp" accept',
            'firewall-cmd --remove-port=8080/tcp', 'firewall-cmd --permanent --remove-port=8080/tcp'])
        stopped = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl', 'sh', 'ip'], port=2200)
        stopped.system.spawn = lambda launch, environment: None
        stopped.answer('firewall-cmd --state', 'not running\n', 252)
        stopped.answer('firewall-offline-cmd --list-services', 'ssh\n')
        stopped.answer('ip -o route get 198.51.100.7', '198.51.100.7 via 10.0.0.1 dev eth1 src 10.0.0.5 uid 0 \\    cache\n')
        stopped.answer('firewall-offline-cmd --get-default-zone', 'public\n')
        stopped.answer('firewall-offline-cmd --get-zone-of-interface=eth1', 'internal\n')
        stopped.answer('firewall-offline-cmd --zone=internal --query-port=2200/tcp', 'no\n', 1)
        stopped.answer('systemctl is-enabled', 'disabled\n', 1)
        state = stopped.system.firewall_state()
        self.assertEqual((state['active'], [rule['text'] for rule in state['rules']]), (False, ['service ssh']))
        after = stopped.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}})
        self.assertEqual([call for call in stopped.changes() if 'query-port' not in call and 'is-enabled' not in call and 'zone-of-interface' not in call and not call.startswith(('ip ', 'systemd-run'))],
                         ['firewall-offline-cmd --add-port=2200/tcp', 'firewall-offline-cmd --zone=internal --add-port=2200/tcp', 'systemctl enable --now firewalld.service'])
        script = (stopped.root / 'run/nito-system/firewall-guard.sh').read_text()
        self.assertEqual(after['guard'], 60)
        self.assertIn(str(stopped.root / 'bin/systemctl') + ' stop firewalld.service || ok=0', script)
        self.assertIn(str(stopped.root / 'bin/systemctl') + ' disable firewalld.service || ok=0', script)

    def test_firewalld_zones_are_read_only_and_checked(self):
        server = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        server.answer('firewall-cmd --state', 'running\n')
        server.answer('firewall-cmd --get-default-zone', 'public\n')
        server.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        server.answer('firewall-cmd --permanent --get-zones', 'block internal public trusted\n')
        server.answer('firewall-cmd --permanent --zone=public --list-interfaces', 'eth0\n')
        server.answer('firewall-cmd --permanent --zone=internal --list-interfaces', 'eth1 wg0\n')
        server.answer('firewall-cmd --permanent --zone=internal --list-services', 'mdns samba-client\n')
        server.answer('firewall-cmd --permanent --zone=internal --list-ports', '8443/tcp\n')
        server.answer('firewall-cmd --permanent --zone=internal --list-rich-rules', 'rule family="ipv4" source address="10.1.0.0/16" accept\n')
        state = server.system.firewall_state({'op': 'inspect', 'topic': 'firewall'})
        self.assertEqual(state['zone'], 'public')
        self.assertNotIn('view', state)
        self.assertEqual(state['zones'], [{'name': 'block', 'interfaces': []}, {'name': 'internal', 'interfaces': ['eth1', 'wg0']},
                                          {'name': 'public', 'interfaces': ['eth0']}, {'name': 'trusted', 'interfaces': []}])
        self.assertEqual([rule['text'] for rule in state['rules']], ['service ssh'])
        internal = server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'internal'})
        self.assertEqual(internal['view'], {'zone': 'internal', 'status': 'ok', 'rules': [
            'service mdns', 'service samba-client', 'port 8443/tcp', 'rich rule family="ipv4" source address="10.1.0.0/16" accept']})
        self.assertEqual(([rule['text'] for rule in internal['rules']], internal['snapshot']), (['service ssh'], state['snapshot']))
        self.assertEqual(server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'public'}).get('view'), None)
        self.assertEqual(server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'trusted'})['view'],
                         {'zone': 'trusted', 'status': 'empty', 'rules': []})
        self.assertEqual(server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'gone'})['view'],
                         {'zone': 'gone', 'status': 'missing', 'rules': []})
        server.answer('firewall-cmd --permanent --zone=block --list-ports', '', 1, 'Error: something\n')
        self.assertEqual(server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'block'})['view'],
                         {'zone': 'block', 'status': 'unreadable', 'rules': []})
        for wrong in ('--zone=x', 'a b', '', 'x' * 65, 7):
            self.refused(lambda: server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': wrong}), 'unsupported')
        self.assertEqual(server.changes(), [])
        server.answer('firewall-cmd --permanent --get-zones', '', 1)
        failed = server.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'internal'})
        self.assertEqual((failed['zones'], failed['view']), ([], {'zone': 'internal', 'status': 'unreadable', 'rules': []}))
        stopped = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        stopped.answer('firewall-cmd --state', 'not running\n', 252)
        stopped.answer('firewall-offline-cmd --get-default-zone', 'public\n')
        stopped.answer('firewall-offline-cmd --get-zones', 'internal public\n')
        stopped.answer('firewall-offline-cmd --zone=internal --list-interfaces', 'eth1\n')
        stopped.answer('firewall-offline-cmd --zone=internal --list-ports', '9000/udp\n')
        view = stopped.system.firewall_state({'op': 'inspect', 'topic': 'firewall', 'zone': 'internal'})
        self.assertEqual((view['active'], view['zones'][0], view['view']),
                         (False, {'name': 'internal', 'interfaces': ['eth1']}, {'zone': 'internal', 'status': 'ok', 'rules': ['port 9000/udp']}))

    def test_rules_are_split_by_direction_with_the_default_for_everything_else(self):
        server = self.server(['ufw'], port=22)
        (server.root / 'etc/default').mkdir()
        (server.root / 'etc/default/ufw').write_text('IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n')
        server.answer('ufw status', 'Status: active\n')
        server.answer('ufw show added', 'ufw allow 22/tcp\nufw deny out 25/tcp\nufw allow in 443/tcp\nufw reject out to 203.0.113.9 port 80 proto tcp\n')
        state = server.system.firewall_state()
        self.assertEqual([(rule['text'], rule['direction']) for rule in state['rules']],
                         [('allow 22/tcp', 'in'), ('deny out 25/tcp', 'out'), ('allow in 443/tcp', 'in'), ('reject out to 203.0.113.9 port 80 proto tcp', 'out')])
        self.assertEqual((state['policy'], state['outgoing']), ({'in': 'deny', 'out': 'allow'}, True))
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '22', 'protocol': 'tcp', 'verdict': 'deny'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '1:1024', 'protocol': 'tcp', 'verdict': 'deny', 'from': '198.51.100.0/24'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '80', 'protocol': 'tcp', 'verdict': 'drop'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '80', 'protocol': 'tcp', 'direction': 'forward'})), 'unsupported')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'add', 'port': '22', 'protocol': 'tcp', 'verdict': 'deny', 'from': '10.0.0.0/8'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '23', 'protocol': 'tcp', 'verdict': 'deny'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '22', 'protocol': 'udp', 'verdict': 'deny'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '25', 'protocol': 'tcp', 'verdict': 'deny', 'direction': 'out'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '22', 'protocol': 'tcp', 'verdict': 'deny', 'direction': 'out'}))
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '1024:65535', 'protocol': 'tcp', 'verdict': 'deny',
                                                                        'direction': 'out', 'to': '198.51.100.7'})), 'blocked')
        server.system.handle(dict(request, action={'kind': 'add', 'port': '443', 'protocol': 'tcp', 'direction': 'out', 'to': '203.0.113.0/24'}))
        server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'deny out 25/tcp'}))
        self.assertEqual(server.changes(), ['ufw deny from 10.0.0.0/8 to any port 22 proto tcp', 'ufw deny 23/tcp', 'ufw deny 22/udp', 'ufw deny out 25/tcp',
                                            'ufw deny out 22/tcp', 'ufw allow out to 203.0.113.0/24 port 443 proto tcp', 'ufw --force delete deny out 25/tcp'])
        plain = self.server(['ufw'], port=22)
        plain.answer('ufw status', 'Status: inactive\n')
        self.assertEqual(plain.system.firewall_state()['policy'], {'in': 'unknown', 'out': 'unknown'})
        unknown = self.server(['ufw'], port=0)
        unknown.answer('ufw status', 'Status: active\n')
        state = unknown.system.firewall_state()
        self.refused(lambda: unknown.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                    'action': {'kind': 'add', 'port': '80', 'protocol': 'tcp', 'verdict': 'deny'}}), 'uncertain')

    def test_the_default_can_be_changed_without_losing_ssh_in_either_direction(self):
        def ufw(added, defaults='DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n', port=22):
            server = self.server(['ufw'], port=port)
            (server.root / 'bin/sh').write_text('')
            server.system.spawn = lambda launch, environment: None
            (server.root / 'etc/default').mkdir()
            (server.root / 'etc/default/ufw').write_text(defaults)
            server.answer('ufw status', 'Status: active\n')
            server.answer('ufw show added', added)
            return server, server.system.firewall_state()
        server, state = ufw('ufw allow 22/tcp\n')
        self.assertEqual(state['defaults'], {'in': True, 'out': True})
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}))
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'out', 'verdict': 'allow'}))
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'in', 'verdict': 'deny'}))
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'in', 'verdict': 'allow'}))
        self.assertEqual(server.changes(), ['ufw allow out proto tcp from any port 22', 'ufw default deny outgoing', 'ufw default allow outgoing',
                                            'ufw default deny incoming', 'ufw default allow incoming'])
        for wrong in ({'direction': 'forward', 'verdict': 'deny'}, {'direction': 'out', 'verdict': 'reject'}, {'direction': 'out'}):
            self.refused(lambda: server.system.handle(dict(request, action=dict(wrong, kind='policy'))), 'unsupported')
        server, state = ufw('ufw allow 443/tcp\n', 'DEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n', 2222)
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'policy', 'direction': 'in', 'verdict': 'deny'}})
        self.assertEqual(server.changes(), ['ufw allow 2222/tcp', 'ufw default deny incoming'])
        server, state = ufw('ufw allow 22/tcp\nufw allow out proto tcp from any port 22\nufw allow out 53\n', 'DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="DROP"\n')
        self.assertEqual(state['policy'], {'in': 'deny', 'out': 'deny'})
        self.assertEqual([(rule['text'], rule['direction'], rule['removable']) for rule in state['rules']],
                         [('allow 22/tcp', 'in', False), ('allow out proto tcp from any port 22', 'out', False), ('allow out 53', 'out', True)])
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'allow out proto tcp from any port 22'})), 'blocked')
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}))
        self.assertEqual(server.changes(), ['ufw default deny outgoing'])
        server, state = ufw('ufw allow 22/tcp\nufw allow out proto tcp from any port 22\n')
        self.assertEqual([rule['removable'] for rule in state['rules']], [False, True])
        for other in ('ufw allow out proto tcp from any port 2222', 'ufw allow out proto udp from any port 22', 'ufw allow out to 203.0.113.9 proto tcp from any port 22',
                      'ufw deny out proto tcp from any port 22', 'ufw allow proto tcp from any port 22'):
            server, state = ufw('ufw allow 22/tcp\n' + other + '\n', 'DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="DROP"\n')
            self.assertTrue(state['rules'][1]['removable'], other)
        server = self.server(['ufw'], port=22)
        (server.root / 'bin/sh').write_text('')
        server.system.spawn = lambda launch, environment: None
        (server.root / 'etc/default').mkdir()
        (server.root / 'etc/default/ufw').write_text('DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="REJECT"\n')
        server.answer('ufw status', 'Status: inactive\n')
        state = server.system.firewall_state()
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}})
        self.assertEqual(server.changes(), ['ufw allow 22/tcp', 'ufw allow out proto tcp from any port 22', 'ufw --force enable'])
        server = self.server(['ufw'], port=0)
        (server.root / 'bin/sh').write_text('')
        server.system.spawn = lambda launch, environment: None
        server.answer('ufw status', 'Status: active\n')
        state = server.system.firewall_state()
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                   'action': {'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}}), 'uncertain')

    def test_the_timer_puts_back_the_default_that_was_there_also_when_that_was_deny(self):
        server = self.server(['ufw', 'sh'], port=22)
        server.system.spawn = lambda launch, environment: None
        (server.root / 'etc/default').mkdir()
        (server.root / 'etc/default/ufw').write_text('DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        server.answer('ufw status', 'Status: active\n'); server.answer('ufw show added', 'ufw allow 22/tcp\n')
        state = server.system.firewall_state()
        self.assertEqual(state['policy']['in'], 'deny')
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'policy', 'direction': 'in', 'verdict': 'deny'}})
        script = (server.root / 'run/nito-system/firewall-guard.sh').read_text()
        self.assertIn(' default deny incoming || ok=0', script)
        self.assertNotIn('default allow incoming', script)

    def test_blocking_by_default_is_undone_unless_a_new_connection_confirms_it(self):
        def ufw(defaults='DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'):
            server = self.server(['ufw', 'sh'], port=22)
            server.started = []
            server.system.spawn = lambda launch, environment: server.started.append([os.path.basename(launch[0])] + list(launch[1:]))
            (server.root / 'etc/default').mkdir()
            (server.root / 'etc/default/ufw').write_text(defaults)
            server.answer('ufw status', 'Status: active\n')
            server.answer('ufw show added', 'ufw allow 22/tcp\n')
            return server
        server = ufw()
        state = server.system.firewall_state()
        self.assertEqual((state['guard'], state['undone']), (0, False))
        after = server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}})
        folder = server.root / 'run/nito-system'
        marker, script = folder / 'firewall-guard', (folder / 'firewall-guard.sh').read_text()
        self.assertEqual(after['guard'], 60)
        self.assertEqual(server.started, [['sh', str(folder / 'firewall-guard.sh'), str(marker), marker.read_text()]])
        self.assertEqual(script.splitlines(), ['sleep 60', '[ "$(cat "$1" 2>/dev/null)" = "$2" ] || exit 0', 'rm -f "$1"', 'n=0', 'while [ $n -lt 3 ]; do', 'ok=1',
                                               str(server.root / 'bin/ufw') + ' default allow outgoing || ok=0',
                                               '[ $ok = 1 ] && { echo 1 >"$1-undone"; exit 0; }', 'n=$((n+1))', 'sleep 5', 'done', 'exit 1'])
        self.assertEqual(oct(marker.stat().st_mode & 0o777), '0o600')
        self.assertEqual(server.system.session, '')
        again = REMOTE.System(dict(server.system.login, session='first'), root=str(server.root), run=server.run, trusted=lambda path: path,
                              programs=(str(server.root / 'bin'),), owner=os.getuid())
        marker.write_text(marker.read_text().rpartition('-')[0] + '-first')
        self.assertEqual(again.handle({'op': 'inspect', 'topic': 'firewall'})['guard'], 60)
        self.assertEqual(again.handle({'op': 'inspect', 'topic': 'firewall'})['guard'], 60)
        self.assertEqual(server.system.handle({'op': 'inspect', 'topic': 'firewall'})['guard'], 60)
        self.assertTrue(marker.exists())
        server.system.session = 'another'
        poll = {'op': 'inspect', 'topic': 'firewall', 'background': True}
        self.assertEqual(server.system.handle(poll)['guard'], 60)
        self.assertTrue(marker.exists())
        self.assertEqual(server.system.handle({'op': 'inspect', 'topic': 'firewall'})['guard'], 0)
        self.assertFalse(marker.exists())
        fake = folder / 'ufw-called'
        runnable = script.replace('sleep 60', 'sleep 0').replace(str(server.root / 'bin/ufw') + ' default allow outgoing', 'echo undone >' + shlex.quote(str(fake)))
        (folder / 'try.sh').write_text(runnable)
        subprocess.run(['sh', str(folder / 'try.sh'), str(marker), 'token-1'], check=True)
        self.assertFalse(fake.exists() or (folder / 'firewall-guard-undone').exists())
        marker.write_text('token-1')
        subprocess.run(['sh', str(folder / 'try.sh'), str(marker), 'other'], check=True)
        self.assertTrue(marker.exists() and not fake.exists())
        subprocess.run(['sh', str(folder / 'try.sh'), str(marker), 'token-1'], check=True)
        self.assertTrue(fake.exists() and not marker.exists() and (folder / 'firewall-guard-undone').exists())
        (folder / 'firewall-guard-undone').unlink(); marker.write_text('token-2')
        (folder / 'fail.sh').write_text(script.replace('sleep 60', 'sleep 0').replace('sleep 5', 'sleep 0').replace(str(server.root / 'bin/ufw') + ' default allow outgoing', 'false'))
        self.assertEqual(subprocess.run(['sh', str(folder / 'fail.sh'), str(marker), 'token-2']).returncode, 1)
        self.assertFalse((folder / 'firewall-guard-undone').exists())
        (folder / 'firewall-guard-undone').write_text('1')
        self.assertTrue(server.system.firewall_state()['undone'])
        self.assertTrue(server.system.handle(poll)['undone'])
        self.assertTrue((folder / 'firewall-guard-undone').exists())
        self.assertTrue(server.system.handle({'op': 'inspect', 'topic': 'firewall'})['undone'])
        self.assertFalse(server.system.handle({'op': 'inspect', 'topic': 'firewall'})['undone'])
        server = ufw('DEFAULT_INPUT_POLICY="REJECT"\nDEFAULT_OUTPUT_POLICY="DROP"\n')
        state = server.system.firewall_state()
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'policy', 'direction': 'out', 'verdict': 'allow'}})
        self.assertEqual(server.started, [])
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'policy', 'direction': 'in', 'verdict': 'deny'}})
        self.assertIn(str(server.root / 'bin/ufw') + ' default reject incoming || ok=0', (server.root / 'run/nito-system/firewall-guard.sh').read_text().splitlines())
        zone = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl', 'sh'], port=22)
        zone.system.spawn = lambda launch, environment: None
        zone.answer('firewall-cmd --state', 'running\n')
        zone.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        zone.answer('firewall-cmd --permanent --get-policies', 'nito-out\n')
        state = zone.system.firewall_state()
        zone.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}})
        self.assertEqual((zone.root / 'run/nito-system/firewall-guard.sh').read_text().splitlines()[6:8],
                         [str(zone.root / 'bin/firewall-cmd') + ' --permanent --policy=nito-out --set-target=CONTINUE || ok=0', str(zone.root / 'bin/firewall-cmd') + ' --reload || ok=0'])

    def test_the_journal_is_cleared_as_a_whole(self):
        server = self.server(['journalctl'])
        server.answer('journalctl -n 1', 'ok\n')
        server.answer('journalctl --no-pager', 'entry\n')
        state = server.system.logs_state({})
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'logs', 'snapshot': state['snapshot'], 'source': 'journal-errors',
                                                   'action': {'kind': 'clear', 'source': 'journal-errors'}}), 'changed')
        state = server.system.logs_state({'source': 'journal-errors'})
        request = {'op': 'apply', 'topic': 'logs', 'snapshot': state['snapshot'], 'source': 'journal-errors'}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'clear', 'source': 'journal'})), 'unsupported')
        server.system.handle(dict(request, action={'kind': 'clear', 'source': 'journal-errors'}))
        self.assertIn('journalctl --rotate', server.calls)
        self.assertIn('journalctl --vacuum-time=1s', server.calls)
        self.assertLess(server.calls.index('journalctl --rotate'), server.calls.index('journalctl --vacuum-time=1s'))
        server.answer('journalctl -n 1', '')
        self.assertIn('journal', [item['id'] for item in server.system.logs_state({'source': 'journal-errors'})['sources']])
        files = self.server([])
        (files.root / 'var/log').mkdir(parents=True, exist_ok=True)
        (files.root / 'var/log/auth.log').write_text('')
        (files.root / 'var/log/syslog').write_text('x\n')
        self.assertEqual([item['id'] for item in files.system.logs_state({})['sources']], ['file:/var/log/syslog', 'file:/var/log/auth.log'])
        self.assertEqual(files.system.logs_state({})['source'], 'file:/var/log/syslog')
        self.assertEqual(files.system.logs_state({'source': 'file:/var/log/auth.log'})['source'], 'file:/var/log/auth.log')

    def test_clear_after_log_rotation_is_refused(self):
        files = self.server([])
        (files.root / 'var/log').mkdir(parents=True, exist_ok=True)
        log = files.root / 'var/log/syslog'
        log.write_text('old\n')
        state = files.system.logs_state({'source': 'file:/var/log/syslog'})
        request = {'op': 'apply', 'topic': 'logs', 'snapshot': state['snapshot'], 'source': 'file:/var/log/syslog'}
        with open(log, 'a') as handle:
            handle.write('more\n')
        self.assertEqual(files.system.logs_state({'source': 'file:/var/log/syslog'})['snapshot'], state['snapshot'])
        os.rename(log, str(log) + '.1')
        log.write_text('new after rotation\n')
        self.refused(lambda: files.system.handle(dict(request, action={'kind': 'clear', 'source': 'file:/var/log/syslog'})), 'changed')
        self.assertEqual((log.read_text(), pathlib.Path(str(log) + '.1').read_text()), ('new after rotation\n', 'old\nmore\n'))
        state = files.system.logs_state({'source': 'file:/var/log/syslog'})
        files.system.handle(dict(request, snapshot=state['snapshot'], action={'kind': 'clear', 'source': 'file:/var/log/syslog'}))
        self.assertEqual(log.read_text(), '')

    def test_clear_refuses_a_rotation_after_the_last_check(self):
        files = self.server([])
        (files.root / 'var/log').mkdir(parents=True, exist_ok=True)
        log = files.root / 'var/log/syslog'
        log.write_text('old\n')
        state = files.system.logs_state({'source': 'file:/var/log/syslog'})
        shown = files.system.logs_state

        def rotating(request):
            result = shown(request)
            if request.get('op') == 'apply' and not log.with_suffix('.1').exists():
                os.rename(log, str(log) + '.1')
                log.write_text('new\n')
            return result
        files.system.logs_state = rotating
        self.refused(lambda: files.system.handle({'op': 'apply', 'topic': 'logs', 'snapshot': state['snapshot'], 'source': 'file:/var/log/syslog',
                                                  'action': {'kind': 'clear', 'source': 'file:/var/log/syslog'}}), 'refused')
        self.assertEqual((log.read_text(), pathlib.Path(str(log) + '.1').read_text()), ('new\n', 'old\n'))

    def test_an_empty_kernel_buffer_is_not_chosen_first(self):
        server = self.server(['journalctl', 'dmesg'])
        server.answer('journalctl -n 1', '')
        server.answer('dmesg', '')
        (server.root / 'var/log').mkdir(parents=True, exist_ok=True)
        (server.root / 'var/log/syslog').write_text('a message\n')
        state = server.system.logs_state({})
        self.assertEqual(state['source'], 'file:/var/log/syslog')
        self.assertIn('dmesg', [item['id'] for item in state['sources']])
        server.answer('dmesg', 'kernel line\n')
        self.assertEqual(server.system.logs_state({})['source'], 'dmesg')

    def test_a_failed_read_is_reported_and_an_empty_journal_is_not_chosen_first(self):
        server = self.server(['journalctl'])
        server.answer('journalctl -n 1', 'ok\n')
        server.answer('journalctl --no-pager', '', 1, 'Failed to open journal: Permission denied')
        state = server.system.logs_state({})
        self.assertEqual((state['text'], state['error']), ('', 'Failed to open journal: Permission denied'))
        server.answer('journalctl --no-pager', '', 0, '')
        self.assertNotIn('error', server.system.logs_state({}))
        server.answer('journalctl -n 1', '')
        (server.root / 'var/log').mkdir(parents=True, exist_ok=True)
        (server.root / 'var/log/syslog').write_text('a message\n')
        state = server.system.logs_state({})
        self.assertEqual(state['source'], 'file:/var/log/syslog')
        self.assertIn('journal', [item['id'] for item in state['sources']])

    def swap_server(self, swaps='', system='ext4', fstab='UUID=1 / ext4 defaults 0 1\n'):
        server = self.server(['swapon', 'swapoff', 'mkswap', 'fallocate', 'dd', 'chattr'])
        (server.root / 'proc').mkdir()
        free = types.SimpleNamespace(f_bavail=524288, f_frsize=4096, f_flag=0)
        statvfs = mock.patch.object(REMOTE.os, 'statvfs', return_value=free)
        statvfs.start()
        self.addCleanup(statvfs.stop)
        (server.root / 'proc/meminfo').write_text('MemTotal:        2048000 kB\nSwapTotal: 0 kB\n')
        (server.root / 'proc/swaps').write_text('Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' + swaps)
        (server.root / 'proc/mounts').write_text('proc /proc proc rw 0 0\n/dev/vda1 / %s rw 0 0\n' % system)
        (server.root / 'etc/fstab').write_text(fstab)
        return server

    def test_swap_is_one_file_of_at_most_half_the_free_space(self):
        server = self.swap_server('/dev/vda2 partition 1048572 2048 -2\n')
        state = server.system.swap_state()
        space = os.statvfs(str(server.root))
        self.assertEqual((state['path'], state['size'], state['memory'], state['supported'], state['used']), ('/swapfile', 0, 2000, True, 2))
        self.assertEqual(state['other'], [{'name': '/dev/vda2', 'kind': 'partition', 'size': 1024}])
        self.assertAlmostEqual(state['max'], space.f_bavail * space.f_frsize // 1048576 // 2, delta=8)
        request = {'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot']}
        for size in (-1, True, '512', 1.5, 1, 127):
            self.refused(lambda: server.system.handle(dict(request, action={'kind': 'set', 'size': size})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'set', 'size': state['max'] + 1})), 'refused')
        self.refused(lambda: server.system.handle(dict(request, snapshot='0' * 64, action={'kind': 'set', 'size': 128})), 'changed')
        self.assertEqual(server.changes(), [])
        path = str(server.root / 'swapfile')
        server.system.handle(dict(request, action={'kind': 'set', 'size': 128}))
        self.assertEqual([call for call in server.calls if call.split()[0] in ('fallocate', 'mkswap', 'swapon', 'swapoff', 'dd', 'chattr')],
                         ['fallocate -l 128M ' + path + '.nito-new', 'mkswap ' + path + '.nito-new', 'swapon ' + path])
        self.assertFalse(os.path.lexists(path + '.nito-new') or os.path.lexists(path + '.nito-old'))
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), '0o600')
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'proc/swaps').write_text('Filename Type Size Used Priority\n/swapfile file 65532 0 -2\n/dev/vda2 partition 1048572 0 -3\n')
        state = server.system.swap_state()
        self.assertEqual((state['size'], len(state['other'])), (64, 1))
        server.calls.clear()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 0}})
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon', 'mkswap')], ['swapoff ' + path])
        self.assertFalse(os.path.exists(path))
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n')
        (server.root / 'swapfile').write_text('x')
        (server.root / 'etc/fstab').write_text('/swapfile none swap sw 0 0\n')
        server.answer('swapoff', '', 255, 'swapoff: Cannot allocate memory')
        error = self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 0}}), 'refused')
        self.assertIn('Cannot allocate memory', error.detail)
        self.assertTrue(os.path.exists(path) and 'swapfile' in (server.root / 'etc/fstab').read_text())

    def test_swap_on_openrc_puts_the_swap_service_in_the_boot_runlevel(self):
        server = self.swap_server()
        for tool in ('rc-service', 'rc-update'):
            (server.root / 'bin' / tool).write_text('')
        for folder in ('etc/init.d', 'run/openrc', 'etc/runlevels/boot'):
            (server.root / folder).mkdir(parents=True)
        (server.root / 'etc/init.d/swap').write_text('#!/sbin/openrc-run\n')
        state = server.system.swap_state()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 128}})
        self.assertIn('rc-update add swap boot', server.calls)
        self.assertIn('/swapfile none swap sw 0 0', (server.root / 'etc/fstab').read_text())
        (server.root / 'etc/runlevels/boot/swap').symlink_to('/etc/init.d/swap')
        (server.root / 'proc/swaps').write_text('Filename Type Size Used Priority\n/swapfile file 131068 0 -2\n')
        server.calls.clear()
        state = server.system.swap_state()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertNotIn('rc-update add swap boot', server.calls)
        plain = self.swap_server()
        state = plain.system.swap_state()
        plain.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 128}})
        self.assertFalse(any(call.startswith('rc-update') for call in plain.calls))

    def test_swap_adopts_the_one_swap_file_the_server_already_has(self):
        server = self.swap_server('/swap.img file 4194300 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n/swap.img none swap sw 0 0\n')
        (server.root / 'swap.img').write_text('x')
        state = server.system.swap_state()
        self.assertEqual((state['path'], state['size'], state['other']), ('/swap.img', 4096, []))
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        path = str(server.root / 'swap.img')
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'fallocate', 'mkswap', 'swapon')],
                         ['fallocate -l 256M ' + path + '.nito-new', 'mkswap ' + path + '.nito-new', 'swapoff ' + path, 'swapon ' + path])
        self.assertFalse(os.path.lexists(path + '.nito-old'))
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swap.img none swap sw 0 0\n')
        self.assertFalse(os.path.exists(str(server.root / 'swapfile')))
        for swaps, made in (('/dev/vda2 partition 1048572 0 -2\n', None), ('/a.swap file 1048572 0 -2\n/b.swap file 1048572 0 -3\n', ('a.swap', 'b.swap')),
                            ('/odd$name file 1048572 0 -2\n', ('odd$name',)), ('/gone.swap file 1048572 0 -2\n', None)):
            server = self.swap_server(swaps)
            for name in made or ():
                (server.root / name).write_text('x')
            state = server.system.swap_state()
            self.assertEqual((state['path'], state['size'], len(state['other'])), ('/swapfile', 0, swaps.count('\n')))
        server = self.swap_server('/linked.swap file 1048572 0 -2\n')
        (server.root / 'real').write_text('x'); os.symlink(str(server.root / 'real'), str(server.root / 'linked.swap'))
        self.assertEqual(server.system.swap_state()['path'], '/swapfile')
        server = self.swap_server('/swapfile file 131068 0 -2\n/swap.img file 1048572 0 -3\n')
        (server.root / 'swap.img').write_text('x')
        state = server.system.swap_state()
        self.assertEqual((state['path'], state['size'], len(state['other'])), ('/swapfile', 128, 1))

    def test_swap_never_removes_a_file_that_is_not_swap_and_never_empties_fstab(self):
        server = self.swap_server()
        (server.root / 'swapfile').write_text('mine'); (server.root / 'nito.swap').write_text('also mine')
        state = server.system.swap_state()
        self.assertEqual(state['path'], '/nito.swap')
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 128}}), 'refused')
        self.assertEqual(((server.root / 'swapfile').read_text(), (server.root / 'nito.swap').read_text()), ('mine', 'also mine'))
        self.assertEqual([call for call in server.calls if call.split()[0] in ('fallocate', 'mkswap', 'swapon', 'swapoff', 'dd')], [])
        server = self.swap_server(fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'swapfile').write_text('not swap')
        state = server.system.swap_state()
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 128}}), 'refused')
        self.assertEqual((server.root / 'swapfile').read_text(), 'not swap')
        server = self.swap_server(fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'swapfile').write_bytes(b'\0' * 4086 + b'SWAPSPACE2')
        state = server.system.swap_state()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 128}})
        self.assertIn('mkswap ' + str(server.root / 'swapfile') + '.nito-new', server.calls)
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        server = self.swap_server(fstab='UUID=1 / ext4 defaults 0 1\nUUID=2 /home ext4 defaults 0 2\n')
        table, real = str(server.root / 'etc/fstab'), open
        def unreadable(name, *arguments, **options):
            if str(name) == table and not any('w' in str(argument) for argument in arguments):
                raise OSError(5, 'Input/output error')
            return real(name, *arguments, **options)
        with mock.patch('builtins.open', unreadable):
            self.refused(lambda: server.system.swap_table('/swapfile', True), 'refused')
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\nUUID=2 /home ext4 defaults 0 2\n')
        (server.root / 'etc/fstab').write_text('/swapfile /mnt ext4 defaults 0 2\n/swapfile none swap sw 0 0\n'); (server.root / 'etc/fstab.nito').write_text('backup')
        server.system.swap_table('/swapfile', False)
        self.assertEqual(((server.root / 'etc/fstab').read_text(), (server.root / 'etc/fstab.nito').read_text()), ('/swapfile /mnt ext4 defaults 0 2\n', 'backup'))

    def test_swap_table_shares_the_lock_of_disks_and_keeps_rights_and_other_lines(self):
        server = self.swap_server(fstab='UUID=1 / ext4 defaults 0 1\n')
        table = server.root / 'etc/fstab'
        os.chmod(table, 0o600)
        server.system.swap_table('/swapfile', True)
        self.assertEqual((table.read_text(), stat.S_IMODE(os.stat(table).st_mode)), ('UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n', 0o600))
        lock = os.open(str(server.root / 'etc/.fstab.nito.lock'), os.O_RDWR)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with mock.patch('time.sleep'):
                self.refused(lambda: server.system.swap_table('/swapfile', False), 'refused')
        finally:
            os.close(lock)
        self.assertIn('/swapfile', table.read_text())
        read, calls = server.system.swap_lines, []
        def changed(path):
            calls.append(path)
            if len(calls) == 2:
                table.write_text(table.read_text() + 'UUID=3 /data ext4 defaults 0 2\n')
            return read(path)
        with mock.patch.object(server.system, 'swap_lines', changed):
            self.refused(lambda: server.system.swap_table('/swapfile', False), 'refused')
        self.assertEqual(table.read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\nUUID=3 /data ext4 defaults 0 2\n')
        self.assertEqual([name for name in os.listdir(server.root / 'etc') if '.nito-' in name], [])

    def test_swap_resize_keeps_options_and_recovers_from_the_last_fstab_write(self):
        server = self.swap_server('/swapfile file 131068 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw,pri=100 0 0\n')
        (server.root / 'swapfile').write_text('x')
        path = str(server.root / 'swapfile')
        state = server.system.swap_state()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw,pri=100 0 0\n')
        self.assertIn('swapon -p 100 ' + path, server.calls)
        server = self.swap_server('/swapfile file 131068 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n')
        (server.root / 'swapfile').write_text('old')
        path = str(server.root / 'swapfile')
        state = server.system.swap_state()
        def write_fails(name, present, line=None):
            raise OSError(28, 'No space left on device')
        server.system.swap_table = write_fails
        with self.assertRaises(OSError):
            server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        calls = [call for call in server.calls if call.split()[0] in ('swapoff', 'swapon', 'fallocate')]
        self.assertEqual(calls, ['fallocate -l 256M ' + path + '.nito-new', 'swapoff ' + path, 'swapon ' + path, 'swapoff ' + path, 'swapon ' + path])
        self.assertEqual((server.root / 'swapfile').read_text(), 'old')
        self.assertFalse(os.path.lexists(path + '.nito-new') or os.path.lexists(path + '.nito-old'))
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n')

    def test_swap_comes_back_when_the_old_file_cannot_be_removed(self):
        import unittest.mock
        server = self.swap_server('/swapfile file 131068 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw,pri=5 0 0\n')
        (server.root / 'swapfile').write_text('x')
        path = str(server.root / 'swapfile')
        state = server.system.swap_state()
        real = os.unlink
        def refuse(name, *more, **options):
            if str(name) == path:
                raise PermissionError(1, 'Operation not permitted')
            return real(name, *more, **options)
        with unittest.mock.patch.object(REMOTE.os, 'unlink', refuse), self.assertRaises(OSError):
            server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 0}})
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon')], ['swapoff ' + path, 'swapon -p 5 ' + path])
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw,pri=5 0 0\n')
        self.assertTrue(os.path.exists(path))
        server.calls.clear()
        rename = os.rename
        def stuck(source, target, *more, **options):
            if str(source) == path:
                raise PermissionError(1, 'Operation not permitted')
            return rename(source, target, *more, **options)
        with unittest.mock.patch.object(REMOTE.os, 'rename', stuck), self.assertRaises(OSError):
            server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon')], ['swapoff ' + path, 'swapon -p 5 ' + path])
        self.assertEqual((server.root / 'swapfile').read_text(), 'x')
        self.assertFalse(os.path.lexists(path + '.nito-new') or os.path.lexists(path + '.nito-old'))
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw,pri=5 0 0\n')

    def test_swap_keeps_the_old_file_when_the_time_of_the_request_runs_out(self):
        server = self.swap_server('/swapfile file 131068 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'swapfile').write_text('x')
        path = str(server.root / 'swapfile')
        state = server.system.swap_state()
        real, limits = server.system.run, []
        def slow(arguments, data=None, timeout=20):
            limits.append((os.path.basename(arguments[0]), timeout))
            if os.path.basename(arguments[0]) == 'swapoff':
                server.system.deadline -= 45
            return real(arguments, data, timeout)
        server.system.run = slow
        server.system.deadline = REMOTE.time.monotonic() + 62
        with self.assertRaises(REMOTE.Error) as raised:
            server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual(raised.exception.code, 'timeout')
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon', 'fallocate')],
                         ['fallocate -l 256M ' + path + '.nito-new', 'swapoff ' + path, 'swapon ' + path])
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        self.assertEqual((server.root / 'swapfile').read_text(), 'x')
        self.assertFalse(os.path.lexists(path + '.nito-new') or os.path.lexists(path + '.nito-old'))
        swapoff = next(limit for name, limit in limits if name == 'swapoff')
        self.assertTrue(20 < swapoff <= 62 - REMOTE.SWAP_RESERVE)
        server.calls.clear()
        server.system.deadline = REMOTE.time.monotonic() + 22
        with self.assertRaises(REMOTE.Error):
            server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon', 'fallocate')], [])

    def test_swap_is_replaced_only_once_the_new_file_exists(self):
        for refuse in (False, True):
            server = self.swap_server('/swapfile file 8388604 0 -2\n' if refuse else '/swapfile file 131068 0 -2\n',
                                      system='ext3', fstab='UUID=1 / ext3 defaults 0 1\n/swapfile none swap sw 0 0\n')
            if not refuse:
                real_tool = server.system.tool
                server.system.tool = lambda name: None if name == 'mkswap' else real_tool(name)
            else:
                server.answer('fallocate', '', 1, 'fallocate: Operation not supported')
            (server.root / 'swapfile').write_text('old')
            path = str(server.root / 'swapfile')
            state = server.system.swap_state()
            with mock.patch.object(REMOTE.os, 'statvfs', lambda name: type('S', (), {'f_bavail': 1 << 30, 'f_frsize': 4096, 'f_flag': 0})()):
                state = server.system.swap_state()
                with self.assertRaises(REMOTE.Error):
                    server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 16384 if refuse else 256}})
            self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon')], [])
            self.assertEqual((server.root / 'swapfile').read_text(), 'old')
            self.assertFalse(os.path.lexists(path + '.nito-new'))
            self.assertIn('/swapfile none swap sw 0 0', (server.root / 'etc/fstab').read_text())
        server = self.swap_server(fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'swapfile').write_bytes(b'\0' * 4086 + b'SWAPSPACE2')
        state = server.system.swap_state()
        server.system.deadline = REMOTE.time.monotonic() + 22
        with self.assertRaises(REMOTE.Error):
            server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        self.assertTrue((server.root / 'swapfile').read_bytes().endswith(b'SWAPSPACE2'))
        server = self.swap_server('/swapfile file 131068 0 -2\n')
        (server.root / 'swapfile').write_text('old')
        state = server.system.swap_state()
        real = os.statvfs
        with mock.patch.object(REMOTE.os, 'statvfs', lambda name: real(name) if str(name) == str(server.root) + '/' else type('S', (), {'f_bavail': 100, 'f_frsize': 1048576, 'f_flag': 0})()):
            error = self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}}), 'refused')
        self.assertIn('free space', error.detail)
        self.assertEqual([call for call in server.calls if call.split()[0] in ('fallocate', 'swapoff', 'swapon')], [])

    def test_swap_is_turned_on_again_when_fstab_cannot_be_changed(self):
        server = self.swap_server('/swapfile file 131068 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'swapfile').write_text('x')
        state = server.system.swap_state()
        def broken(name, present, line=None):
            raise REMOTE.Error('The server did not accept the change.', 'refused', 'fstab')
        server.system.swap_table = broken
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 0}}), 'refused')
        path = str(server.root / 'swapfile')
        self.assertEqual([call for call in server.calls if call.split()[0] in ('swapoff', 'swapon', 'mkswap')], ['swapoff ' + path, 'swapon ' + path])
        self.assertTrue(os.path.exists(path))
        server.calls.clear()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')

    def test_the_fstab_scratch_file_follows_no_link_and_the_ssh_rule_check_knows_a_source_port(self):
        server = self.swap_server(fstab='UUID=1 / ext4 defaults 0 1\n')
        sentinel = server.root / 'sentinel'; sentinel.write_text('do not change')
        os.symlink(str(sentinel), str(server.root / 'etc/fstab.nito-swap'))
        server.system.swap_table('/swapfile', True)
        self.assertEqual(sentinel.read_text(), 'do not change')
        self.assertFalse(os.path.islink(str(server.root / 'etc/fstab')))
        self.assertEqual((server.root / 'etc/fstab').read_text(), 'UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        self.assertEqual(oct((server.root / 'etc/fstab').stat().st_mode & 0o777), '0o644')
        server.system.port, server.system.reaches = 22, lambda source: True
        self.assertFalse(server.system.covers('ufw', 'allow from 198.51.100.7 port 22 to any port 443 proto tcp'))
        self.assertFalse(server.system.covers('ufw', 'allow from 198.51.100.7 port 22'))
        self.assertTrue(server.system.covers('ufw', 'allow from 198.51.100.7 to any port 22 proto tcp'))
        self.assertTrue(server.system.covers('ufw', 'allow 22/tcp'))

    def test_a_failed_resize_puts_the_old_swap_back(self):
        server = self.swap_server('/swapfile file 131068 0 -2\n', fstab='UUID=1 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n')
        (server.root / 'swapfile').write_text('x')
        state = server.system.swap_state()
        answers, original = iter([(1, b'', b'mkswap: failed')]), server.system.run
        server.system.run = lambda arguments, data=None, timeout=20: next(answers, None) or original(arguments, data, timeout) if os.path.basename(arguments[0]) == 'mkswap' else original(arguments, data, timeout)
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}}), 'refused')
        path = str(server.root / 'swapfile')
        self.assertEqual((server.root / 'swapfile').read_text(), 'x')
        self.assertIn('/swapfile none swap sw 0 0', (server.root / 'etc/fstab').read_text())
        self.assertEqual([call for call in server.calls if call.split()[0] in ('fallocate', 'swapon', 'swapoff')], ['fallocate -l 256M ' + path + '.nito-new'])
        self.assertFalse(os.path.lexists(path + '.nito-new'))

    def test_a_log_is_read_and_cleared_only_as_the_file_that_was_checked(self):
        server = self.server([])
        (server.root / 'var/log').mkdir(parents=True, exist_ok=True)
        log, other = server.root / 'var/log/syslog', server.root / 'important'
        log.write_text('line\n'); other.write_text('keep me')
        chosen = next(item for item in server.system.log_sources() if item['id'] == 'file:/var/log/syslog')
        log.unlink(); os.symlink(str(other), str(log))
        self.refused(lambda: server.system.log_open(chosen, os.O_RDWR), 'refused')
        (server.root / 'var/log/new').write_text('another file'); os.replace(str(server.root / 'var/log/new'), str(log))
        self.refused(lambda: server.system.log_open(chosen, os.O_RDONLY), 'refused')
        self.assertEqual(other.read_text(), 'keep me')

    def test_swap_falls_back_and_cleans_up(self):
        server = self.swap_server()
        path = str(server.root / 'swapfile')
        state = server.system.swap_state()
        answers = iter([(255, b'', b'swapon: swapfile has holes'), (0, b'', b'')])
        original = server.system.run
        server.system.run = lambda arguments, data=None, timeout=20: next(answers) if os.path.basename(arguments[0]) == 'swapon' else original(arguments, data, timeout)
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual([call for call in server.calls if call.split()[0] in ('fallocate', 'dd')], ['fallocate -l 256M ' + path + '.nito-new', 'dd if=/dev/zero of=' + path + ' bs=1M count=256'])
        self.assertIn('/swapfile none swap sw 0 0', (server.root / 'etc/fstab').read_text())
        server = self.swap_server()
        server.answer('swapon', '', 255, 'swapon: Operation not permitted')
        state = server.system.swap_state()
        error = self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}}), 'refused')
        self.assertIn('Operation not permitted', error.detail)
        self.assertFalse(os.path.exists(str(server.root / 'swapfile')))
        self.assertNotIn('swapfile', (server.root / 'etc/fstab').read_text())
        server = self.swap_server(system='zfs')
        state = server.system.swap_state()
        self.assertFalse(state['supported'])
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}}), 'unsupported')
        self.assertEqual(server.changes(), [])
        server = self.swap_server(system='btrfs')
        state = server.system.swap_state()
        server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}})
        self.assertEqual([call.split()[0] for call in server.calls if call.split()[0] in ('chattr', 'fallocate', 'mkswap', 'swapon')], ['chattr', 'fallocate', 'mkswap', 'swapon'])
        server = self.swap_server()
        (server.root / 'swapfile').write_text('not swap')
        self.assertEqual(server.system.swap_state()['path'], '/nito.swap')

    def test_the_connection_is_named_by_the_client_address_and_port(self):
        saved = os.environ.get('SSH_CONNECTION')
        try:
            os.environ['SSH_CONNECTION'] = '203.0.113.9 51000 198.51.100.4 22'
            first = REMOTE.context()
            os.environ['SSH_CONNECTION'] = '203.0.113.9 51001 198.51.100.4 22'
            second = REMOTE.context()
            os.environ['SSH_CONNECTION'] = ''
            none = REMOTE.context()
        finally:
            if saved is None:
                os.environ.pop('SSH_CONNECTION', None)
            else:
                os.environ['SSH_CONNECTION'] = saved
        self.assertEqual((len(first['session']), first['port'], first['client'], first['server']), (16, 22, '203.0.113.9', '198.51.100.4'))
        self.assertNotEqual(first['session'], second['session'])
        self.assertEqual(none['session'], '')

    def test_swap_is_refused_where_it_would_break_the_system(self):
        server = self.swap_server(system='btrfs')
        self.assertTrue(server.system.swap_state()['supported'])
        (server.root / '.snapshots').mkdir()
        state = server.system.swap_state()
        self.assertFalse(state['supported'])
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'swap', 'snapshot': state['snapshot'], 'action': {'kind': 'set', 'size': 256}}), 'unsupported')
        self.assertEqual(server.changes(), [])

    def test_a_rule_can_cover_a_whole_address_but_never_the_own_one(self):
        server = self.server(['ufw'], port=22)
        server.answer('ufw status', 'Status: active\n')
        server.answer('ufw show added', 'ufw allow 22/tcp\n')
        state = server.system.firewall_state()
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        for own in ('198.51.100.7', '198.51.100.0/24', '0.0.0.0/0'):
            self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'from': own})), 'blocked')
            self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'direction': 'out', 'to': own})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'port': '', 'from': 'not an address'})), 'unsupported')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'from': '203.0.113.9'}))
        server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'allow', 'from': '10.0.0.0/8', 'port': ''}))
        server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'direction': 'out', 'to': '203.0.113.0/24'}))
        server.system.handle(dict(request, action={'kind': 'add', 'verdict': 'allow', 'direction': 'out', 'to': '2001:db8::1'}))
        self.assertEqual(server.changes(), ['ufw deny from 203.0.113.9', 'ufw allow from 10.0.0.0/8', 'ufw deny out to 203.0.113.0/24', 'ufw allow out to 2001:db8::1'])
        hidden = self.server(['ufw'], port=22, client='')
        hidden.answer('ufw status', 'Status: active\n')
        hidden.answer('ufw show added', 'ufw allow 22/tcp\n')
        state = hidden.system.firewall_state()
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: hidden.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'from': '203.0.113.9'})), 'blocked')
        self.refused(lambda: hidden.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'port': '22', 'protocol': 'tcp', 'from': '203.0.113.9'})), 'blocked')
        hidden.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'port': '25', 'protocol': 'tcp', 'from': '203.0.113.9'}))
        self.assertEqual(hidden.changes(), ['ufw deny from 203.0.113.9 to any port 25 proto tcp'])
        zone = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        zone.answer('firewall-cmd --state', 'running\n')
        zone.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        zone.answer('firewall-cmd --permanent --get-policies', 'nito-out\n')
        state = zone.system.firewall_state()
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        zone.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'from': '203.0.113.9'}))
        zone.system.handle(dict(request, action={'kind': 'add', 'verdict': 'deny', 'direction': 'out', 'to': '2001:db8::/32'}))
        self.assertEqual(zone.changes(), [
            'firewall-cmd --add-rich-rule=rule family="ipv4" source address="203.0.113.9" reject',
            'firewall-cmd --permanent --add-rich-rule=rule family="ipv4" source address="203.0.113.9" reject',
            'firewall-cmd --policy=nito-out --add-rich-rule=rule family="ipv6" destination address="2001:db8::/32" reject',
            'firewall-cmd --permanent --policy=nito-out --add-rich-rule=rule family="ipv6" destination address="2001:db8::/32" reject'])

    def test_firewalld_blocks_all_outgoing_through_the_target_of_its_policy(self):
        server = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        (server.root / 'bin/sh').write_text('')
        server.system.spawn = lambda launch, environment: None
        server.answer('firewall-cmd --state', 'running\n')
        server.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        state = server.system.firewall_state()
        self.assertEqual(state['defaults'], {'in': False, 'out': True})
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'in', 'verdict': 'deny'})), 'unsupported')
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}))
        self.assertEqual(server.changes(), [
            'firewall-cmd --permanent --new-policy=nito-out', 'firewall-cmd --permanent --policy=nito-out --add-ingress-zone=HOST',
            'firewall-cmd --permanent --policy=nito-out --add-egress-zone=ANY', 'firewall-cmd --reload',
            'firewall-cmd --policy=nito-out --add-source-port=22/tcp', 'firewall-cmd --permanent --policy=nito-out --add-source-port=22/tcp',
            'firewall-cmd --permanent --policy=nito-out --set-target=REJECT', 'firewall-cmd --reload'])
        server.calls.clear()
        server.answer('firewall-cmd --permanent --get-policies', 'nito-out\n')
        server.answer('firewall-cmd --permanent --policy=nito-out --list-source-ports', '22/tcp\n')
        server.answer('firewall-cmd --permanent --policy=nito-out --get-target', 'REJECT\n')
        state = server.system.firewall_state()
        self.assertEqual((state['policy']['out'], [(rule['text'], rule['direction'], rule['removable']) for rule in state['rules']]),
                         ('reject', [('service ssh', 'in', False), ('out source-port 22/tcp', 'out', False)]))
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'out source-port 22/tcp'})), 'blocked')
        server.system.handle(dict(request, action={'kind': 'policy', 'direction': 'out', 'verdict': 'allow'}))
        self.assertEqual(server.changes(), ['firewall-cmd --permanent --policy=nito-out --set-target=CONTINUE', 'firewall-cmd --reload'])
        unsaved = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=2222)
        (unsaved.root / 'bin/sh').write_text('')
        unsaved.system.spawn = lambda launch, environment: None
        unsaved.answer('firewall-cmd --state', 'running\n')
        unsaved.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        unsaved.answer('firewall-cmd --permanent --get-policies', 'nito-out\n')
        state = unsaved.system.firewall_state()
        self.refused(lambda: unsaved.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                    'action': {'kind': 'policy', 'direction': 'out', 'verdict': 'deny'}}), 'uncertain')
        self.assertEqual(unsaved.changes(), [])

    def test_firewalld_blocks_incoming_and_keeps_outgoing_rules_in_a_policy(self):
        server = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        server.answer('firewall-cmd --state', 'running\n')
        server.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        server.answer('firewall-cmd --permanent --get-target', 'default\n')
        server.answer('firewall-cmd --permanent --get-policies', 'allow-host-ipv6\n')
        state = server.system.firewall_state()
        self.assertEqual((state['policy'], state['outgoing'], [rule['direction'] for rule in state['rules']]), ({'in': 'reject', 'out': 'allow'}, True, ['in']))
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '22', 'protocol': 'tcp', 'verdict': 'deny'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'add', 'port': '1:65535', 'protocol': 'tcp', 'verdict': 'deny', 'direction': 'out',
                                                                        'to': '198.51.100.0/24'})), 'blocked')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'add', 'port': '23', 'protocol': 'tcp', 'verdict': 'deny'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '3306', 'protocol': 'tcp', 'verdict': 'deny', 'from': '10.0.0.0/8'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '25', 'protocol': 'tcp', 'direction': 'out', 'verdict': 'deny'}))
        self.assertEqual(server.changes(), [
            'firewall-cmd --add-rich-rule=rule port port="23" protocol="tcp" reject', 'firewall-cmd --permanent --add-rich-rule=rule port port="23" protocol="tcp" reject',
            'firewall-cmd --add-rich-rule=rule family="ipv4" source address="10.0.0.0/8" port port="3306" protocol="tcp" reject',
            'firewall-cmd --permanent --add-rich-rule=rule family="ipv4" source address="10.0.0.0/8" port port="3306" protocol="tcp" reject',
            'firewall-cmd --permanent --new-policy=nito-out', 'firewall-cmd --permanent --policy=nito-out --add-ingress-zone=HOST',
            'firewall-cmd --permanent --policy=nito-out --add-egress-zone=ANY', 'firewall-cmd --reload',
            'firewall-cmd --policy=nito-out --add-rich-rule=rule port port="25" protocol="tcp" reject',
            'firewall-cmd --permanent --policy=nito-out --add-rich-rule=rule port port="25" protocol="tcp" reject'])
        server.calls.clear()
        server.answer('firewall-cmd --permanent --get-policies', 'allow-host-ipv6 nito-out\n')
        server.answer('firewall-cmd --permanent --policy=nito-out --list-ports', '443/tcp\n')
        server.answer('firewall-cmd --permanent --policy=nito-out --list-rich-rules', 'rule port port="25" protocol="tcp" reject\n')
        state = server.system.firewall_state()
        self.assertEqual([(rule['text'], rule['direction'], rule['removable']) for rule in state['rules']],
                         [('service ssh', 'in', False), ('out port 443/tcp', 'out', True), ('out rich rule port port="25" protocol="tcp" reject', 'out', True)])
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        server.system.handle(dict(request, action={'kind': 'add', 'port': '53', 'protocol': 'udp', 'direction': 'out'}))
        server.system.handle(dict(request, action={'kind': 'add', 'port': '80', 'protocol': 'tcp', 'direction': 'out', 'verdict': 'deny', 'to': '203.0.113.9'}))
        server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'out rich rule port port="25" protocol="tcp" reject'}))
        server.system.handle(dict(request, action={'kind': 'delete', 'rule': 'out port 443/tcp'}))
        self.assertEqual(server.changes(), [
            'firewall-cmd --policy=nito-out --add-port=53/udp', 'firewall-cmd --permanent --policy=nito-out --add-port=53/udp',
            'firewall-cmd --policy=nito-out --add-rich-rule=rule family="ipv4" destination address="203.0.113.9" port port="80" protocol="tcp" reject',
            'firewall-cmd --permanent --policy=nito-out --add-rich-rule=rule family="ipv4" destination address="203.0.113.9" port port="80" protocol="tcp" reject',
            'firewall-cmd --policy=nito-out --remove-rich-rule=rule port port="25" protocol="tcp" reject',
            'firewall-cmd --permanent --policy=nito-out --remove-rich-rule=rule port port="25" protocol="tcp" reject',
            'firewall-cmd --policy=nito-out --remove-port=443/tcp', 'firewall-cmd --permanent --policy=nito-out --remove-port=443/tcp'])
        for target, expected in (('%%REJECT%%', 'reject'), ('DROP', 'deny'), ('ACCEPT', 'allow'), ('', 'unknown')):
            server.answer('firewall-cmd --permanent --get-target', target + '\n')
            self.assertEqual(server.system.firewall_state()['policy']['in'], expected, target)
        old = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=22)
        old.answer('firewall-cmd --state', 'running\n')
        old.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        old.answer('firewall-cmd --permanent --get-policies', '', 2, 'usage: see firewall-cmd man page')
        state = old.system.firewall_state()
        self.assertFalse(state['outgoing'])
        self.refused(lambda: old.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                'action': {'kind': 'add', 'port': '25', 'protocol': 'tcp', 'direction': 'out', 'verdict': 'deny'}}), 'unsupported')
        unsaved = self.server(['firewall-cmd', 'firewall-offline-cmd', 'systemctl'], port=2222)
        unsaved.answer('firewall-cmd --state', 'running\n')
        unsaved.answer('firewall-cmd --permanent --list-services', 'ssh\n')
        state = unsaved.system.firewall_state()
        self.refused(lambda: unsaved.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'],
                                                    'action': {'kind': 'add', 'port': '25', 'protocol': 'tcp', 'direction': 'out', 'verdict': 'deny'}}), 'uncertain')
        self.assertEqual(unsaved.changes(), [])

    def test_other_firewalls_are_shown_read_only(self):
        server = self.server(['nft'])
        server.answer('nft list ruleset', 'table inet filter {\n\tchain input {\n\t\ttcp dport 22 accept\n\t}\n}\n')
        state = server.system.firewall_state()
        self.assertEqual((state['kind'], state['active'], state['editable'], len(state['rules'])), ('nftables', True, False, 5))
        self.assertEqual(([rule['direction'] for rule in state['rules']], state['policy']), (['both', 'both', 'both', 'both', 'both'], {'in': 'allow', 'out': 'allow'}))
        hooked = self.server(['nft'])
        hooked.answer('nft list ruleset', 'table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n'
                      '\tchain output {\n\t\ttype filter hook output priority filter;\n\t\ttcp dport 25 drop\n\t}\n}\n')
        chains = hooked.system.firewall_state()
        self.assertEqual(([rule['direction'] for rule in chains['rules']], chains['policy']),
                         (['both', 'in', 'in', 'in', 'in', 'out', 'out', 'out', 'out', 'both'], {'in': 'deny', 'out': 'allow'}))
        self.assertFalse(any(rule['removable'] for rule in state['rules']))
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'disable'}}), 'unsupported')
        server = self.server(['iptables'])
        server.answer('iptables -S', '-P INPUT DROP\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n')
        state = server.system.firewall_state()
        self.assertEqual((state['kind'], state['active'], state['editable'], len(state['rules'])), ('iptables', True, False, 4))
        self.assertEqual(([rule['direction'] for rule in state['rules']], state['policy']), (['in', 'in', 'out', 'in'], {'in': 'deny', 'out': 'allow'}))

    def test_firewall_logs_are_read_for_any_firewall(self):
        packet = 'IN=eth0 OUT= MAC=aa SRC=203.0.113.9 DST=198.51.100.2 LEN=60 PROTO=TCP SPT=40000 DPT=23'
        server = self.server(['ufw', 'journalctl'])
        server.answer('ufw status verbose', 'Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n')
        server.answer('ufw status', 'Status: active\n')
        server.answer('journalctl --no-pager -q -o short-iso -n 4000 _TRANSPORT=kernel', '2026-11-25T10:00:00+0100 host kernel: usb 1-1: new device\n'
                      '2026-11-25T10:00:01+0100 host kernel: [UFW BLOCK] ' + packet + '\n2026-11-25T10:00:02+0100 host ufw-init[77]: firewall started \x1b[0m\n')
        (server.root / 'var/log/ufw.log').write_text('repeats the journal\n')
        (server.root / 'var/log/lfd.log').write_text('lfd: blocked 203.0.113.9\n')
        plain = server.system.firewall_state({'op': 'inspect'})
        self.assertNotIn('log', plain)
        state = server.system.firewall_state({'op': 'inspect', 'logs': True})
        self.assertEqual(state['log'].splitlines(), ['# journal', '2026-11-25T10:00:01+0100 host kernel: [UFW BLOCK] ' + packet,
                                                     '2026-11-25T10:00:02+0100 host ufw-init[77]: firewall started  [0m', '# /var/log/lfd.log', 'lfd: blocked 203.0.113.9'])
        self.assertEqual((state['logging'], state['snapshot']), ('Logging: on (low)', plain['snapshot']))
        query = next(call for call in server.calls if call.startswith('journalctl'))
        self.assertTrue(query.endswith('+ _SYSTEMD_UNIT=ulogd2.service') and '+ _SYSTEMD_UNIT=firewalld.service' in query)
        self.assertEqual([call for call in server.changes() if not call.startswith('journalctl --no-pager -q ')], [])
        server = self.server(['iptables', 'dmesg'])
        server.answer('iptables -S', '-P INPUT DROP\n-A INPUT -j LOG\n')
        server.answer('dmesg', '[  1.0] eth0: link up\n[  2.0] ' + packet + '\n')
        (server.root / 'var/log/messages').write_text('Nov 25 host sshd: session opened\nNov 25 host kernel: ' + packet + '\n')
        os.symlink('/etc/shadow', server.root / 'var/log/ufw.log')
        (server.root / 'var/log/firewalld').write_bytes(b'\x00' * 64)
        state = server.system.firewall_state({'op': 'inspect', 'logs': True})
        self.assertEqual(state['log'].splitlines(), ['# dmesg', '[  2.0] ' + packet, '# /var/log/messages', 'Nov 25 host kernel: ' + packet])
        self.assertEqual((state['kind'], state['logging']), ('iptables', ''))
        server = self.server(['firewall-cmd', 'journalctl'])
        server.answer('journalctl', '', 1, 'No journal files were found.')
        server.answer('firewall-cmd --get-log-denied', 'off\n')
        (server.root / 'var/log/firewalld').write_text('WARNING: ZONE_ALREADY_SET\n')
        state = server.system.firewall_state({'op': 'inspect', 'logs': True})
        self.assertEqual((state['log'], state['logging']), ('WARNING: ZONE_ALREADY_SET', 'LogDenied: off'))
        server = self.server(['nft'])
        server.answer('nft list ruleset', 'table inet filter {\n}\n')
        self.assertEqual(server.system.firewall_state({'op': 'inspect', 'logs': True})['log'], '')

    def test_turning_ufw_on_also_starts_it_at_boot(self):
        def enabled(server):
            server.answer('ufw status', 'Status: inactive\n')
            server.answer('ufw show added', 'ufw allow 22/tcp\n')
            state = server.system.firewall_state()
            server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'enable'}})
            return server.changes()
        arch = self.server(['ufw', 'systemctl'])
        (arch.root / 'run/systemd/system').mkdir(parents=True)
        arch.answer('systemctl is-enabled ufw.service', 'disabled\n', 1)
        self.assertEqual(enabled(arch), ['ufw --force enable', 'systemctl is-enabled ufw.service', 'systemctl enable ufw.service'])
        debian = self.server(['ufw', 'systemctl'])
        (debian.root / 'run/systemd/system').mkdir(parents=True)
        debian.answer('systemctl is-enabled ufw.service', 'enabled\n')
        self.assertEqual(enabled(debian), ['ufw --force enable', 'systemctl is-enabled ufw.service'])
        alpine = self.server(['ufw', 'rc-service', 'rc-update'])
        for folder in ('etc/init.d', 'run/openrc', 'etc/runlevels/default'):
            (alpine.root / folder).mkdir(parents=True)
        (alpine.root / 'etc/init.d/ufw').write_text('#!/sbin/openrc-run\n')
        self.assertEqual(enabled(alpine), ['ufw --force enable', 'rc-update add ufw default'])
        (alpine.root / 'etc/runlevels/default/ufw').symlink_to('/etc/init.d/ufw')
        alpine.calls.clear()
        self.assertEqual(enabled(alpine), ['ufw --force enable'])
        void = self.server(['ufw', 'sv'])
        (void.root / 'etc/sv/ufw').mkdir(parents=True)
        (void.root / 'etc/sv/ufw/run').write_text('#!/bin/sh\n')
        (void.root / 'etc/sv/ufw/supervise').mkdir()
        ready = (void.root / 'etc/sv/ufw/supervise/ok')
        os.mkfifo(ready)
        self.addCleanup(os.close, os.open(ready, os.O_RDONLY | os.O_NONBLOCK))
        (void.root / 'var/service').mkdir(parents=True)
        self.assertEqual(enabled(void), ['ufw --force enable'])
        self.assertEqual(os.readlink(void.root / 'var/service/ufw'), str(void.root / 'etc/sv/ufw'))
        plain = self.server(['ufw'])
        self.assertEqual(enabled(plain), ['ufw --force enable'])
        old = void.root / 'etc/sv/old/supervise'
        old.mkdir(parents=True)
        os.mkfifo(old / 'ok')
        with mock.patch.object(time, 'sleep') as slept:
            self.refused(lambda: REMOTE.System.runit_wait(str(old.parent)), 'timeout')
        self.assertEqual(slept.call_count, 120)
        reader = os.open(old / 'ok', os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        with mock.patch.object(time, 'sleep') as slept:
            REMOTE.System.runit_wait(str(old.parent))
        self.assertEqual(slept.call_count, 0)

    def test_a_server_without_a_firewall_offers_to_install_one(self):
        server = self.server(['iptables', 'apt-get', 'sh'])
        server.answer('iptables -S', '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n')
        server.answer('apt-get --version', 'apt 2.6.1 (amd64)\n')
        state = server.system.firewall_state()
        self.assertEqual((state['kind'], state['installable'], state['editable'], state['rules'], state['job']), ('none', 'ufw', False, [], None))
        server.answer('iptables -S', '', 2, 'xtables-nft-multi: ables-restore\n * iptables-nft-save\n')
        self.assertEqual(server.system.firewall_state()['kind'], 'none')
        server.answer('iptables -S', '-P INPUT ACCEPT\n-N ufw-user-input\n-N ufw-before-input\n')
        self.assertEqual(server.system.firewall_state()['kind'], 'none')
        started = []
        server.system.spawn = lambda launch, environment: started.append(launch)
        request = {'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'enable'})), 'unsupported')
        after = server.system.handle(dict(request, action={'kind': 'install'}))
        self.assertEqual(started[0][-6:], [str(server.root / 'bin/apt-get'), '-y', '-o', 'DPkg::Lock::Timeout=600', 'install', 'ufw'])
        self.assertEqual((after['kind'], after['job']['kind'], after['job']['running']), ('none', 'package', True))
        self.refused(lambda: server.system.handle(dict(request, snapshot=after['snapshot'], action={'kind': 'install'})), 'refused')
        for tools, release, expected in ((['dnf'], 'ID=fedora\n', ['-y', 'install', 'firewalld']), (['zypper'], 'ID=opensuse-leap\nID_LIKE="suse opensuse"\n', ['--non-interactive', 'install', 'firewalld']),
                                         (['pacman'], 'ID=arch\n', ['-S', '--noconfirm', '--needed', 'ufw']), (['apk'], 'ID=alpine\n', ['--wait', '3600', 'add', 'ufw']),
                                         (['xbps-install'], 'ID=void\n', ['-S', '-y', 'ufw']),
                                         (['emerge'], 'ID=gentoo\n', ['--ask=n', '--quiet-build=y', '--color=n', '--nospinner', 'net-firewall/ufw'])):
            other = self.server(tools + ['sh', 'firewall-offline-cmd'], port=2200)
            (other.root / 'etc/os-release').write_text(release)
            self.assertEqual(other.system.firewall_package()[2][1:], expected)
        fedora = self.server(['dnf', 'sh', 'firewall-offline-cmd'], port=2200)
        launched = []
        fedora.system.spawn = lambda launch, environment: launched.append(launch)
        state = fedora.system.firewall_state()
        self.assertEqual((state['kind'], state['installable']), ('none', 'firewalld'))
        fedora.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}})
        folder = fedora.root / 'run/nito-system'
        self.assertTrue((folder / 'firewalld-new').exists())
        (folder / 'exit').write_text('0\n')
        (fedora.root / 'bin/firewall-cmd').write_text('')
        fedora.system.tools = {}
        fedora.answer('firewall-cmd --state', 'not running\n', 252)
        state = fedora.system.firewall_state()
        self.assertEqual((state['kind'], state['active'], state['job']['exit']), ('firewalld', False, 0))
        self.assertIn('firewall-offline-cmd --add-port=2200/tcp', fedora.calls)
        self.assertFalse((folder / 'firewalld-new').exists())
        for tools in ([], ['swupd']):
            self.assertEqual((self.server(tools).system.firewall_state()['kind'], self.server(tools).system.firewall_state()['installable']), ('none', ''))

    def test_a_program_keeps_the_name_it_is_started_with(self):
        folder = tempfile.TemporaryDirectory(dir='/root' if os.getuid() == 0 and os.path.isdir('/root') else None)
        self.addCleanup(folder.cleanup)
        real, link = os.path.join(folder.name, 'xtables-nft-multi'), os.path.join(folder.name, 'iptables')
        with open(real, 'w') as handle:
            handle.write('#!/bin/sh\n')
        os.chmod(real, 0o755)
        os.symlink('xtables-nft-multi', link)
        if os.getuid() == 0:
            self.assertEqual(REMOTE.trusted_program(link), link)
            os.symlink(folder.name, folder.name + '-sbin')
            self.addCleanup(os.unlink, folder.name + '-sbin')
            self.assertEqual(REMOTE.trusted_program(folder.name + '-sbin/iptables'), folder.name + '-sbin/iptables')
            os.chmod(real, 0o777)
            self.refused(lambda: REMOTE.trusted_program(link), 'unsupported')
        source = (ROOT / 'src/server_system_remote.py').read_text()
        self.assertIn('return asked', source)

    def test_connection_services(self):
        server = self.server(['systemctl'], module=SERVICES)
        (server.root / 'run/systemd/system').mkdir(parents=True)
        server.answer('systemctl list-units', 'dropbear.service loaded active running SSH\nsshd@node.service loaded active running SSH\n')
        server.answer('systemctl list-unit-files', '')
        state = server.system.services_state()
        for name in ('dropbear.service', 'sshd@node.service'):
            self.refused(lambda: server.system.services_apply({'kind': 'stop', 'name': name}, state), 'blocked')
        self.assertEqual(server.changes(), [])

    def test_services_list_and_protected_units(self):
        self.assertEqual(SERVICES.TOPICS, ('services',))
        self.refused(lambda: self.server(['systemctl']).system.handle({'op': 'inspect', 'topic': 'services'}), 'unsupported')
        server = self.server(['systemctl'], module=SERVICES)
        self.refused(server.system.services_state, 'unsupported')
        (server.root / 'run/systemd/system').mkdir(parents=True)
        server.answer('systemctl list-units', UNITS)
        server.answer('systemctl list-unit-files', UNIT_FILES)
        state = server.system.services_state()
        self.assertEqual([(item['name'], item['status'], item['startup']) for item in state['services']], [
            ('nginx.service', 'failed', 'disabled'), ('cron.service', 'running', 'enabled'), ('setup.service', 'exited', ''),
            ('ssh.service', 'running', 'enabled'), ('apt-daily.service', 'stopped', 'static'), ('rsync.service', 'stopped', 'disabled')])
        self.assertEqual([item['name'] for item in state['services'] if item['protected']], ['ssh.service'])
        self.assertNotIn('timers', state)
        server.answer('systemctl list-timers', 'NEXT LEFT LAST PASSED UNIT ACTIVATES\nMon 2026-12-07 00:00:00 CET 5 days left - - fstrim.timer fstrim.service\x07\n\n1 timers listed.\n')
        timers = server.system.services_state({'timers': True})
        self.assertIn('systemctl list-timers --all --no-pager --full', server.calls)
        self.assertTrue(timers['timers'].startswith('NEXT LEFT') and 'fstrim.timer fstrim.service\n' in timers['timers'] and '\x07' not in timers['timers'])
        self.assertEqual(timers['snapshot'], state['snapshot'])
        server.answer('systemctl list-timers', '', 1, 'Unknown operation list-timers.')
        self.assertEqual(server.system.services_state({'timers': True})['timers_error'], 'Unknown operation list-timers.')
        request = {'op': 'apply', 'topic': 'services'}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'stop', 'name': 'ssh.service'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'disable', 'name': 'ssh.service'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'restart', 'name': 'missing.service'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'mask', 'name': 'cron.service'})), 'unsupported')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'restart', 'name': 'ssh.service'}))
        server.system.handle(dict(request, action={'kind': 'start', 'name': 'nginx.service'}))
        self.assertEqual(server.changes(), ['systemctl restart -- ssh.service', 'systemctl start -- nginx.service'])
        server.answer('systemctl stop', '', 1, 'Failed to stop cron.service: Access denied')
        error = self.refused(lambda: server.system.handle(dict(request, action={'kind': 'stop', 'name': 'cron.service'})), 'refused')
        self.assertIn('Access denied', error.detail)
        self.assertFalse(any(item['reload'] for item in state['services']))
        server.answer('systemctl show', 'Id=cron.service\nCanReload=no\n\nId=ssh.service\nCanReload=yes\n\nId=nginx.service\nCanReload=yes\n')
        self.assertEqual([item['name'] for item in server.system.services_state()['services'] if item['reload']], ['ssh.service'])
        server.calls.clear()
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'reload', 'name': 'cron.service'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'reload', 'name': 'nginx.service'})), 'blocked')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'reload', 'name': 'ssh.service'}))
        self.assertEqual(server.changes(), ['systemctl reload -- ssh.service'])
        server.answer('systemctl status', '* cron.service - Regular background program processing daemon\n     Active: active (running)\n')
        self.assertNotIn('detail', server.system.services_state({'detail': 'missing.service'}))
        self.assertNotIn('detail', server.system.services_state({'detail': ['cron.service']}))
        detail = server.system.services_state({'detail': 'cron.service'})['detail']
        self.assertEqual((detail['name'], detail['text'].splitlines()[1].strip()), ('cron.service', 'Active: active (running)'))
        self.assertIn('systemctl status --no-pager --lines=0 -- cron.service', server.calls)

    def test_services_on_openrc(self):
        server = self.server(['rc-service', 'rc-update'], module=SERVICES)
        for folder in ('etc/init.d', 'run/openrc/started', 'run/openrc/failed', 'etc/runlevels/default', 'etc/runlevels/boot', 'etc/runlevels/sysinit'):
            (server.root / folder).mkdir(parents=True)
        scripts = {'sshd': '#!/sbin/openrc-run\ndescription="OpenBSD Secure Shell server"\nextra_started_commands="reload"\nreload() {\n\t:\n}\n',
                   'nginx': '#!/sbin/openrc-run\ndescription="Nginx http and reverse proxy server"\nextra_started_commands="reload reopen upgrade"\nreload() {\n\t:\n}\n',
                   'crond': '#!/sbin/openrc-run\n', 'chronyd': '#!/sbin/openrc-run\n', 'localmount': '#!/sbin/openrc-run\ndescription="Mounts disks"\n',
                   'devfs': '#!/sbin/openrc-run\n', 'net.eth0': '#!/sbin/openrc-run\n', 'functions.sh': '# not a service\n', 'plain': '#!/bin/sh\n',
                   'rsync': '#! /bin/sh\n### BEGIN INIT INFO\n# Provides: rsync\n# Short-Description: fast remote file copy program daemon\n### END INIT INFO\nreload)\n'}
        for name, text in scripts.items():
            (server.root / 'etc/init.d' / name).write_text(text)
            (server.root / 'etc/init.d' / name).chmod(0o755)
        (server.root / 'etc/init.d/notrun').write_text('#!/sbin/openrc-run\n')
        for level, name in (('default', 'sshd'), ('default', 'crond'), ('default', 'nginx'), ('boot', 'localmount'), ('sysinit', 'devfs'), ('default', 'net.eth0')):
            (server.root / 'etc/runlevels' / level / name).symlink_to('/etc/init.d/' + name)
        for name in ('sshd', 'crond', 'localmount', 'devfs', 'net.eth0'):
            (server.root / 'run/openrc/started' / name).symlink_to('/etc/init.d/' + name)
        (server.root / 'run/openrc/failed/nginx').symlink_to('/etc/init.d/nginx')
        state = server.system.services_state()
        self.assertEqual(state['init'], 'openrc')
        self.assertEqual([(item['name'], item['status'], item['startup'], item['protected'], item['reload']) for item in state['services']], [
            ('nginx', 'failed', 'enabled', False, False), ('crond', 'running', 'enabled', False, False), ('devfs', 'running', 'enabled', True, False),
            ('localmount', 'running', 'enabled', True, False), ('net.eth0', 'running', 'enabled', True, False), ('sshd', 'running', 'enabled', True, True),
            ('chronyd', 'stopped', 'disabled', False, False), ('rsync', 'stopped', 'disabled', False, False)])
        self.assertEqual(state['services'][-1]['description'], 'fast remote file copy program daemon')
        self.assertEqual(state['services'][-3]['description'], 'OpenBSD Secure Shell server')
        request = {'op': 'apply', 'topic': 'services'}
        for kind, name in (('stop', 'sshd'), ('disable', 'sshd'), ('stop', 'localmount'), ('restart', 'devfs'), ('disable', 'net.eth0')):
            self.refused(lambda: server.system.handle(dict(request, action={'kind': kind, 'name': name})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'reload', 'name': 'crond'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'start', 'name': 'functions.sh'})), 'unsupported')
        self.assertEqual(server.changes(), [])
        for kind, name in (('restart', 'sshd'), ('reload', 'sshd'), ('start', 'chronyd'), ('enable', 'chronyd'), ('disable', 'crond'), ('stop', 'crond')):
            server.system.handle(dict(request, action={'kind': kind, 'name': name}))
        self.assertEqual(server.changes(), ['rc-service sshd restart', 'rc-service sshd reload', 'rc-service chronyd start', 'rc-update add chronyd default',
                                            'rc-update del crond default', 'rc-service crond stop'])
        server.answer('rc-service crond status', ' * status: started\n')
        detail = server.system.services_state({'detail': 'crond'})['detail']
        self.assertEqual(detail, {'name': 'crond', 'text': '* status: started\n\nRunlevels: default'})
        self.assertNotIn('detail', server.system.services_state({'detail': 'missing'}))
        bare = self.server(['rc-service', 'rc-update'], module=SERVICES)
        (bare.root / 'etc/init.d').mkdir(parents=True)
        self.refused(bare.system.services_state, 'unsupported')

    def test_services_on_runit(self):
        server = self.server(['sv'], module=SERVICES)
        for name in ('sshd', 'cronie', 'nginx', 'dhcpcd'):
            (server.root / 'etc/sv' / name / 'supervise').mkdir(parents=True)
            (server.root / 'etc/sv' / name / 'run').write_text('#!/bin/sh\n')
            ready = (server.root / 'etc/sv' / name / 'supervise/ok')
            os.mkfifo(ready)
            self.addCleanup(os.close, os.open(ready, os.O_RDONLY | os.O_NONBLOCK))
        (server.root / 'etc/sv/empty').mkdir()
        (server.root / 'var/service').mkdir(parents=True)
        for name, stat in (('sshd', 'run'), ('cronie', 'run'), ('dhcpcd', 'down')):
            (server.root / 'var/service' / name).symlink_to(server.root / 'etc/sv' / name)
            (server.root / 'etc/sv' / name / 'supervise/stat').write_text(stat + '\n')
        state = server.system.services_state()
        self.assertEqual(state['init'], 'runit')
        self.assertEqual([(item['name'], item['status'], item['startup'], item['protected'], item['reload']) for item in state['services']], [
            ('cronie', 'running', 'enabled', False, False), ('sshd', 'running', 'enabled', True, False),
            ('dhcpcd', 'stopped', 'enabled', True, False), ('nginx', 'stopped', 'disabled', False, False)])
        request = {'op': 'apply', 'topic': 'services'}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'stop', 'name': 'sshd'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'start', 'name': 'dhcpcd'})), 'blocked')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'start', 'name': 'empty'})), 'unsupported')
        self.assertEqual(server.changes(), [])
        server.system.handle(dict(request, action={'kind': 'start', 'name': 'nginx'}))
        self.assertEqual(os.readlink(server.root / 'var/service/nginx'), str(server.root / 'etc/sv/nginx'))
        self.assertTrue((server.root / 'etc/sv/nginx/down').exists())
        (server.root / 'etc/sv/nginx/supervise/stat').write_text('run\n')
        self.assertEqual([(item['status'], item['startup']) for item in server.system.services_state()['services'] if item['name'] == 'nginx'], [('running', 'disabled')])
        server.system.handle(dict(request, action={'kind': 'enable', 'name': 'nginx'}))
        self.assertFalse((server.root / 'etc/sv/nginx/down').exists())
        server.system.handle(dict(request, action={'kind': 'disable', 'name': 'cronie'}))
        self.assertTrue((server.root / 'etc/sv/cronie/down').exists() and (server.root / 'var/service/cronie').is_symlink())
        server.system.handle(dict(request, action={'kind': 'restart', 'name': 'sshd'}))
        server.system.handle(dict(request, action={'kind': 'stop', 'name': 'cronie'}))
        service = str(server.root / 'var/service')
        self.assertEqual(server.changes(), ['sv -w 30 up %s/nginx' % service, 'sv -w 30 restart %s/sshd' % service, 'sv -w 30 down %s/cronie' % service])
        server.answer('sv status %s/cronie' % service, 'down: cronie: 3s, normally up\n')
        self.assertEqual(server.system.services_state({'detail': 'cronie'})['detail']['text'], 'down: cronie: 3s, normally up')
        server.system.handle(dict(request, action={'kind': 'disable', 'name': 'nginx'}))
        os.unlink(server.root / 'var/service/nginx')
        os.unlink(server.root / 'etc/sv/nginx/supervise/stat')
        server.system.handle(dict(request, action={'kind': 'enable', 'name': 'nginx'}))
        self.assertTrue((server.root / 'var/service/nginx').is_symlink() and not (server.root / 'etc/sv/nginx/down').exists())

    def test_logs_are_detected_and_read_from_the_end(self):
        server = self.server(['journalctl'])
        self.refused(lambda: (server.answer('journalctl -n 1', '', 1), server.system.logs_state())[1], 'unsupported')
        log = server.root / 'var/log'
        (log / 'auth.log').write_text(''.join('line %d\n' % number for number in range(1, 1001)) + 'bad \x1b[31m\x07 text\n')
        (log / 'syslog').write_text('')
        (log / 'wtmp').write_bytes(b'\x00' * 64)
        (log / 'postgresql').mkdir()
        (log / 'postgresql/postgresql-16-main.log').write_text('database ready\n')
        os.symlink('/etc/shadow', log / 'messages')
        state = server.system.logs_state({})
        self.assertEqual([item['id'] for item in state['sources']], ['file:/var/log/syslog', 'file:/var/log/auth.log', 'file:/var/log/postgresql/postgresql-16-main.log'])
        self.assertEqual(state['source'], 'file:/var/log/auth.log')
        state = server.system.logs_state({'source': 'file:/var/log/auth.log', 'lines': 10})
        self.assertEqual(state['text'].splitlines()[0], 'line 992')
        self.assertEqual(state['text'].splitlines()[-1], 'bad  [31m  text')
        self.assertEqual(server.system.logs_state({'source': 'file:/etc/shadow'})['source'], 'file:/var/log/auth.log')
        self.refused(lambda: server.system.logs_state({'lines': 100000}), 'unsupported')
        request = {'op': 'apply', 'topic': 'logs', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'delete', 'source': 'file:/var/log/auth.log'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'clear', 'source': 'file:/etc/shadow'})), 'unsupported')
        self.refused(lambda: server.system.handle(dict(request, action={'kind': 'clear', 'source': 'file:/var/log/wtmp'})), 'unsupported')
        self.assertGreater((log / 'auth.log').stat().st_size, 0)
        kept = ((log / 'auth.log').stat().st_ino, (log / 'auth.log').stat().st_mode)
        after = server.system.handle(dict(request, source='file:/var/log/auth.log', action={'kind': 'clear', 'source': 'file:/var/log/auth.log'}))
        self.assertEqual(((log / 'auth.log').stat().st_size, after['source'], after['text']), (0, 'file:/var/log/auth.log', ''))
        self.assertEqual(((log / 'auth.log').stat().st_ino, (log / 'auth.log').stat().st_mode), kept)
        self.assertIn('file:/var/log/auth.log', [item['id'] for item in server.system.logs_state({})['sources']])
        self.assertEqual((log / 'postgresql/postgresql-16-main.log').read_text(), 'database ready\n')
        self.assertFalse([call for call in server.calls if '--rotate' in call or '--vacuum' in call])
        server.answer('journalctl -n 1', 'ok\n')
        server.answer('journalctl --no-pager -q -o short-iso -n 50 -p 3', '2026-11-20T10:00:00+0100 host kernel: failure\n')
        state = server.system.logs_state({'source': 'journal-errors', 'lines': 50})
        server.answer('journalctl --no-pager -q -o short-iso -n 50 -u cron.service -p 4 --since -1h', '2026-11-20T10:00:00+0100 host cron[1]: narrowed\n')
        narrowed = server.system.logs_state({'source': 'journal', 'lines': 50, 'unit': 'cron.service', 'priority': 4, 'since': 'hour'})
        self.assertEqual(narrowed['text'], '2026-11-20T10:00:00+0100 host cron[1]: narrowed')
        server.calls.clear()
        server.system.logs_state({'source': 'journal-errors', 'lines': 50, 'unit': 'cron.service', 'priority': 4, 'since': 'day'})
        self.assertIn('journalctl --no-pager -q -o short-iso -n 50 -p 3 --since -1d', server.calls)
        server.calls.clear()
        server.system.logs_state({'source': 'journal-errors', 'lines': 50, 'since': 'boot'})
        self.assertIn('journalctl --no-pager -q -o short-iso -n 50 -p 3 -b -1', server.calls)
        for extra in ({'unit': 'cron'}, {'unit': '--file=/etc/shadow'}, {'unit': 5}, {'priority': 8}, {'priority': True}, {'priority': '3'}, {'since': 'ever'}, {'since': '-1h'}):
            self.refused(lambda extra=extra: server.system.logs_state(dict({'source': 'journal', 'lines': 50}, **extra)), 'unsupported')
        self.assertEqual([item['id'] for item in state['sources']][:4], ['journal', 'journal-errors', 'journal-kernel', 'journal-logins'])
        self.assertEqual(state['text'], '2026-11-20T10:00:00+0100 host kernel: failure')

    def test_idle_daemons_do_not_make_the_package_manager_busy(self):
        server = self.server(['apt-get'])
        for number, program in ((101, 'unattended-upgr'), (102, 'packagekitd'), (103, 'sshd')):
            (server.root / 'proc' / str(number)).mkdir(parents=True)
            (server.root / 'proc' / str(number) / 'comm').write_text(program + '\n')
        self.assertEqual((server.system.manager_busy('apt'), server.system.manager_busy('dnf'), server.system.manager_busy('zypper')), ('', '', ''))
        (server.root / 'proc/104').mkdir()
        (server.root / 'proc/104/comm').write_text('dpkg\n')
        self.assertEqual(server.system.manager_busy('apt'), 'dpkg (104)')

    def process(self, server, number, program, words, parent=1):
        folder = server.root / 'proc' / str(number)
        folder.mkdir(parents=True)
        (folder / 'comm').write_text(program + '\n')
        (folder / 'cmdline').write_bytes(b'\0'.join(word.encode() for word in words) + b'\0')
        (folder / 'stat').write_text('%d (%s) S %d %s 12345\n' % (number, program, parent, ' '.join(['0'] * 17)))

    def held(self, server, number, name='var/lib/dpkg/lock-frontend', waiter=0):
        path = server.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('')
        info = os.stat(path)
        entry = '%02x:%02x:%d' % (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
        lines = ['1: FLOCK  ADVISORY  WRITE 55 00:19:777 0 EOF', '2: POSIX  ADVISORY  WRITE %d %s 0 EOF' % (number, entry)]
        if waiter:
            lines.append('2: -> POSIX  ADVISORY  WRITE %d %s 0 EOF' % (waiter, entry))
        (server.root / 'proc').mkdir(exist_ok=True)
        (server.root / 'proc/locks').write_text('\n'.join(lines) + '\n')

    def test_automatic_updates_are_asked_to_make_room_and_the_job_waits(self):
        server = self.server(['apt-get', 'sh', 'ufw-none'])
        server.answer('apt-get -s', APT)
        server.answer('apt-get --version', 'apt 3.0.3 (amd64)\n')
        started, asked = [], []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        server.system.ask = lambda pid: asked.append(pid) or True
        self.process(server, 700, 'unattended-upgr', ['/usr/bin/python3', '/usr/share/unattended-upgrades/unattended-upgrade-shutdown', '--wait-for-signal'])
        self.assertIsNone(server.system.holder('apt'))
        self.process(server, 151398, 'unattended-upgr', ['/usr/bin/python3', '/usr/bin/unattended-upgrade'])
        (server.root / 'proc/151398/cgroup').write_text('0::/system.slice/apt-daily-upgrade.service\n')
        self.held(server, 151398, waiter=4000)
        self.assertEqual(server.system.lock_owner('var/lib/dpkg/lock-frontend'), 151398)
        self.assertEqual(server.system.holder('apt'), {'pid': 151398, 'program': 'unattended-upgrade', 'automatic': True})
        state = server.system.updates_state()
        server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}})
        self.assertEqual((len(started), asked, 'NITO_WAIT_PID' in started[0][1]), (1, [151398], False))
        folder = server.root / 'run/nito-system'
        self.assertEqual((folder / 'apt-yield').read_text(), '151398 12345\n')
        self.assertFalse((folder / 'waiting').exists())
        (folder / 'pid').write_text('%d\n' % os.getpid())
        job = server.system.updates_state()['job']
        self.assertTrue(job['running'])
        self.assertNotIn('waiting', job)
        (folder / 'apt-activity').write_text('{"phase":"run","program":"apt-get","generation":1}')
        self.assertEqual(server.system.updates_state()['job']['activity']['pid'], 151398)
        server.system.updates_state()
        self.assertEqual(asked, [151398])
        for name in ('comm', 'cmdline', 'stat'):
            (server.root / 'proc/151398' / name).unlink()
        (server.root / 'proc/locks').write_text('')
        self.assertNotIn('waiting', server.system.updates_state()['job'])
        self.process(server, 9001, 'dpkg', ['/usr/bin/dpkg', '--configure', '-a'])
        self.held(server, 9001)
        job = server.system.updates_state()['job']
        self.assertEqual((job['waiting'], asked), ({'program': 'dpkg', 'pid': 9001, 'asked': False}, [151398]))
        self.process(server, 9002, 'apt-get', ['/usr/bin/apt-get', '-y', 'upgrade'], parent=os.getpid())
        self.held(server, 9002)
        self.assertNotIn('waiting', server.system.updates_state()['job'])

    def test_firewall_and_updates_refresh_yield_silently(self):
        server = self.server(['apt-get', 'sh'])
        server.answer('apt-get -s', APT)
        server.answer('apt-get --version', 'apt 3.0.3 (amd64)\n')
        started, asked = [], []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        server.system.ask = lambda pid: asked.append(pid) or True
        self.process(server, 151398, 'unattended-upgr', ['/usr/bin/python3', '/usr/bin/unattended-upgrade', '-v'])
        (server.root / 'proc/151398/cgroup').write_text('0::/system.slice/apt-daily-upgrade.service\n')
        self.held(server, 151398)
        state = server.system.handle({'op': 'inspect', 'topic': 'firewall'})
        self.assertEqual((state['kind'], state['installable']), ('none', 'ufw'))
        self.assertEqual(asked, [])
        server.system.handle({'op': 'apply', 'topic': 'firewall', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}})
        self.assertEqual((asked, 'NITO_WAIT_PID' in started[0][1], started[0][0][-2:]), ([151398], False, ['install', 'ufw']))
        server = self.server(['apt-get', 'sh'])
        server.answer('apt-get -s', APT)
        server.answer('apt-get --version', 'apt 3.0.3 (amd64)\n')
        started, asked = [], []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        server.system.ask = lambda pid: asked.append(pid) or True
        self.process(server, 151398, 'unattended-upgr', ['/usr/bin/python3', '/usr/bin/unattended-upgrade'])
        self.held(server, 151398)
        (server.root / 'proc/151398/cgroup').write_text('0::/system.slice/apt-daily-upgrade.service\n')
        state = server.system.updates_state()
        self.assertEqual(asked, [])
        server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'check'}})
        self.assertEqual((asked, 'NITO_WAIT_PID' in started[0][1]), ([151398], False))

    @unittest.skipUnless(shutil.which('flock'), 'flock')
    def test_periodic_lock_lifetime(self):
        server = self.server(['apt-get', 'apt-config', 'flock', 'sh'])
        (server.root / 'usr/lib/apt').mkdir()
        (server.root / 'usr/lib/apt/apt.systemd.daily').touch()
        state = server.root / 'var/lib/custom apt'
        state.mkdir()
        server.answer('apt-config shell', "StateDir='/var/lib/custom apt/'\n")
        server.system.tools['flock'] = shutil.which('flock')
        lock = state / 'daily_lock'
        task = [sys.executable,'-c','import sys; print("entered",flush=True); sys.stdin.readline(); sys.exit(7)']
        launch = server.system.apt_periodic_command(task)
        (server.root / 'run/nito-system/kind').write_text('check\n')
        with lock.open('a') as owner, tempfile.TemporaryFile() as output:
            fcntl.flock(owner, fcntl.LOCK_EX)
            p = subprocess.Popen(launch, stdin=subprocess.PIPE, stdout=output)
            try:
                time.sleep(0.1)
                self.assertIsNone(p.poll())
                self.assertEqual(os.fstat(output.fileno()).st_size, 0)
                fcntl.flock(owner, fcntl.LOCK_UN)
                deadline = time.monotonic() + 5
                while not os.fstat(output.fileno()).st_size and time.monotonic() < deadline:
                    time.sleep(0.02)
                output.seek(0)
                self.assertEqual(output.read(), b'entered\n')
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
                p.stdin.close()
                self.assertEqual(p.wait(timeout=5), 7)
                fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                if not p.stdin.closed: p.stdin.close()
                if p.poll() is None: p.kill()
                p.wait()
        lock.unlink()
        lock.symlink_to(server.root / 'unexpected')
        with self.assertRaises(REMOTE.Error):
            server.system.apt_periodic_command(task)
        self.assertFalse((server.root / 'unexpected').exists())

    def test_manual_unattended_and_shutdown_worker_are_never_signalled(self):
        server = self.server(['apt-get','sh'])
        pid = 12345
        self.process(server,pid,'unattended-upgr',['/usr/bin/python3','/usr/bin/unattended-upgrade','-v'])
        self.held(server,pid)
        self.assertFalse(server.system.holder('apt')['automatic'])
        proc = server.root / 'proc' / str(pid)
        (proc/'cgroup').write_text('0::/system.slice/nito-system-abcd1234.service\n')
        self.assertFalse(server.system.holder('apt')['automatic'])
        (proc/'cgroup').write_text('0::/system.slice/apt-daily-upgrade.service\n')
        self.assertTrue(server.system.holder('apt')['automatic'])
        (proc/'cmdline').write_bytes(b'/usr/bin/python3\x00/usr/share/unattended-upgrades/unattended-upgrade-shutdown\x00')
        self.assertFalse(server.system.holder('apt')['automatic'])

    def test_custom_updater_identity_and_restart_hook_grace(self):
        server = self.server(['apt-get', 'systemctl', 'sh'])
        host = server.system
        pid, client = 21107, 21991
        self.process(server, pid, 'unattended-upgr', ['/usr/bin/python3', '/usr/bin/unattended-upgrade'])
        self.process(server, client, 'systemctl', ['/usr/bin/systemctl', 'restart', 'example.service'])
        (server.root / 'proc/21107/cgroup').write_text('0::/system.slice/fast-security-updates.service\n')
        self.held(server, pid)
        server.answer('systemctl show', '111\n')
        self.assertFalse(host.holder('apt')['automatic'])
        server.answer('systemctl show', '21107\n')
        (server.root / 'proc/21107/cmdline').write_bytes(b'/usr/bin/python3\x00/usr/bin/unattended-upgrades\x00')
        holder = host.holder('apt')
        self.assertTrue(holder['automatic'])
        with mock.patch.object(host, 'ask', return_value=True) as ask, mock.patch.object(host, 'restart_client', return_value=client), \
             mock.patch.object(host, 'stop_restart_client', return_value=True) as stop, mock.patch.object(REMOTE.time, 'monotonic') as clock:
            term, kill = REMOTE.signal.SIGTERM, REMOTE.signal.SIGKILL
            for at, signals, countdown in ((10.25, [], (10,15)), (19.9, [], (1,6)), (20.25, [term], (None,5)),
                                           (24.9, [term], (None,1)), (25.25, [term,kill], (None,None)), (30, [term,kill], (None,None))):
                clock.return_value = at
                activity = dict(holder)
                self.assertTrue(host.make_room(activity))
                self.assertEqual((activity.get('termIn'), activity.get('killIn')), countdown)
                self.assertEqual([call.args[-1] for call in stop.call_args_list], signals)
            ask.assert_called_once_with(pid)
            self.assertEqual(activity['hookPid'], client)
            self.assertEqual(activity['service'], 'fast-security-updates.service')

    def test_restart_hook_ignores_dpkg_and_pid_reuse(self):
        server = self.server(['apt-get', 'systemctl', 'sh'])
        host = server.system
        parent, client = 21107, 21991
        self.process(server, parent, 'unattended-upgr', ['/usr/bin/python3', '/usr/bin/unattended-upgrade'])
        self.process(server, client, 'dpkg', ['/usr/bin/dpkg', '--configure', '-a'], parent=parent)
        tasks = server.root / 'proc' / str(parent) / 'task' / str(parent)
        tasks.mkdir(parents=True)
        (tasks / 'children').write_text(str(client))
        self.assertEqual(host.restart_client(parent), 0)
        db = server.root / 'var/lib/dpkg'; db.mkdir(parents=True, exist_ok=True)
        inner = db / 'lock'; inner.touch()
        locker = subprocess.Popen([sys.executable,'-c',"import fcntl,sys; f=open(sys.argv[1],'r+'); fcntl.lockf(f,fcntl.LOCK_EX); print('ready',flush=True); sys.stdin.readline()",str(inner)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(locker.stdout.readline().strip(), 'ready')
            with mock.patch.object(host,'periodic_upgrade',return_value=True), mock.patch.object(REMOTE.os,'pidfd_open',create=True,side_effect=lambda pid: os.open(os.devnull,os.O_RDONLY)), \
                 mock.patch.object(REMOTE.signal,'pidfd_send_signal',create=True) as send:
                with self.assertRaises(BlockingIOError):
                    host.stop_restart_client(parent, client, 12345, REMOTE.signal.SIGKILL)
                send.assert_not_called()
        finally:
            locker.stdin.close(); locker.wait(timeout=5); locker.stdout.close()
        self.held(server, parent)
        with mock.patch.object(host,'periodic_upgrade',return_value=True), mock.patch.object(REMOTE.os,'pidfd_open',create=True,side_effect=lambda pid: os.open(os.devnull,os.O_RDONLY)), \
             mock.patch.object(host,'restart_client',return_value=client), mock.patch.object(REMOTE.signal,'pidfd_send_signal',create=True) as send:
            self.assertFalse(host.stop_restart_client(parent, client, 99999, REMOTE.signal.SIGKILL))
            send.assert_not_called()

    def test_security_job_waits_for_manual_apt_and_keeps_its_job_state(self):
        server = self.server(['apt-get', 'sh', 'unattended-upgrade'])
        server.answer('apt-get --version', 'apt 3.0.3 (amd64)\n')
        started = []
        server.system.spawn = lambda launch, environment: started.append(environment)
        self.process(server, 9001, 'apt-get', ['/usr/bin/apt-get', 'install', 'nano'])
        self.held(server, 9001)
        holder = server.system.holder('apt')
        server.system.package_job('apt', 'security', ['/usr/bin/unattended-upgrade', '-v'], holder)
        self.assertEqual(started[0]['NITO_WAIT_PID'], '9001')
        with self.assertRaises(REMOTE.Error):
            server.system.package_job('apt', 'package', ['/usr/bin/apt-get', 'install', 'ufw'])
        self.assertEqual(len(started), 1)
        self.assertEqual(server.system.job()['kind'], 'security')

    def test_a_package_manager_that_does_not_wait_itself_is_waited_for_by_the_job(self):
        server = self.server(['apt-get', 'sh'])
        server.answer('apt-get -s', APT)
        server.answer('apt-get --version', 'apt 1.8.2 (amd64)\n')
        started, asked = [], []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        server.system.ask = lambda pid: asked.append(pid) or True
        self.process(server, 4242, 'apt-get', ['/usr/bin/apt-get', 'install', 'nginx'])
        state = server.system.updates_state()
        server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}})
        self.assertEqual((asked, started[0][1]['NITO_WAIT_PID']), ([], '4242'))
        server = self.server(['pacman', 'sh'])
        server.answer('pacman -Qu', 'linux 6.9.1.arch1-1 -> 6.9.2.arch1-1\n')
        started = []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        (server.root / 'var/lib/pacman').mkdir(parents=True)
        (server.root / 'var/lib/pacman/db.lck').write_text('')
        state = server.system.updates_state()
        server.system.handle({'op': 'apply', 'topic': 'updates', 'snapshot': state['snapshot'], 'action': {'kind': 'install'}})
        self.assertEqual((started[0][1]['NITO_WAIT_FILE'], 'NITO_WAIT_PID' in started[0][1]), (str(server.root / 'var/lib/pacman/db.lck'), False))
        (server.root / 'run/nito-system/pid').write_text('%d\n' % os.getpid())
        self.assertEqual(server.system.updates_state()['job']['waiting'], {'program': 'pacman', 'pid': 0, 'asked': False})
        (server.root / 'var/lib/pacman/db.lck').unlink()
        self.assertNotIn('waiting', server.system.updates_state()['job'])

    def test_the_job_script_waits_for_the_other_program_and_then_runs(self):
        server = self.server(['apt-get', 'sh'])
        started = []
        server.system.spawn = lambda launch, environment: started.append((launch, environment))
        lock = server.root / 'lock'
        lock.write_text('')
        sleeper = subprocess.Popen(['sleep', '3'])
        self.addCleanup(sleeper.kill)
        server.system.start_job('package', ['/bin/echo', 'installed'], {'pid': sleeper.pid, 'program': 'sleep', 'automatic': False, 'file': str(lock)})
        launch, environment = started[0]
        folder = server.root / 'run/nito-system'
        job = subprocess.Popen(['/bin/sh'] + launch[1:], env=dict(environment, PATH='/usr/bin:/bin'))
        self.addCleanup(job.kill)
        time.sleep(1.2)
        self.assertEqual((job.poll(), (folder / 'log').exists(), (folder / 'pid').exists()), (None, False, True))
        sleeper.wait()
        time.sleep(2.5)
        self.assertEqual((job.poll(), (folder / 'log').exists()), (None, False))
        lock.unlink()
        self.assertEqual(job.wait(timeout=10), 0)
        self.assertEqual(((folder / 'log').read_text(), (folder / 'exit').read_text()), ('installed\n', '0\n'))

    def test_open_ports_are_read_only_where_ss_exists(self):
        server = self.server(['ufw'], port=22)
        state = server.system.handle({'op': 'inspect', 'topic': 'firewall', 'ports': True})
        self.assertEqual((state['can_ports'], 'log' in state), (False, False))
        server = self.server(['ufw', 'ss'], port=22)
        server.answer('ss -l -n -t -u -p', 'Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n' 'udp   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=612,fd=13))\n'
                      'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=801,fd=3))\ntcp   LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=900,fd=7),("nginx",pid=901,fd=7))\n'
                      'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=801,fd=3))\nnonsense line\n')
        self.assertNotIn('log', server.system.handle({'op': 'inspect', 'topic': 'firewall'}))
        state = server.system.handle({'op': 'inspect', 'topic': 'firewall', 'ports': True})
        self.assertEqual([line.split() for line in state['log'].splitlines()],
                         [['tcp', '22', '0.0.0.0', 'sshd'], ['tcp', '443', '[::]', 'nginx'], ['udp', '53', '127.0.0.53%lo', 'systemd-resolve']])
        self.assertEqual([call for call in server.changes() if not call.startswith('ss ')], [])

    def test_update_output_is_read_in_parts_from_the_start(self):
        server = self.server(['apt-get', 'sh'])
        server.answer('apt-get -s', '0 upgraded.\n')
        server.system.manager_busy = lambda name: ''
        folder = server.root / 'run/nito-system'
        folder.mkdir(mode=0o700)
        (folder / 'kind').write_text('install\n')
        (folder / 'pid').write_text(str(os.getpid()) + '\n')
        first = ('a' * (REMOTE.LOG_PART - 1)).encode() + 'é'.encode()
        (folder / 'log').write_bytes(first + b'\r\nline\x07 two\rthree\r')
        inspect = lambda offset, identity='': server.system.updates_state({'op': 'inspect', 'topic': 'updates', 'logOffset': offset, 'logId': identity})['job']
        part = inspect(0)['output']
        self.assertEqual((part['offset'], part['next'], part['more'], part['text']), (0, REMOTE.LOG_PART - 1, True, 'a' * (REMOTE.LOG_PART - 1)))
        identity = part['id']
        self.assertRegex(identity, r'^\d+:\d+:\d+$')
        part = inspect(part['next'], identity)['output']
        self.assertEqual((part['offset'], part['more'], part['text']), (REMOTE.LOG_PART - 1, False, 'é\nline  two\nthree'))
        self.assertEqual(part['next'], len(first) + len(b'\r\nline\x07 two\rthree'))
        self.assertEqual(inspect(part['next'], identity)['output']['text'], '')
        (folder / 'exit').write_text('0\n')
        job = inspect(part['next'], identity)
        self.assertEqual((job['running'], job['output']['text'], job['output']['more']), (False, '\n', False))
        self.assertEqual(inspect(5, '1:2:3')['output']['offset'], 0)
        self.assertEqual(inspect(10 ** 9, identity)['output']['offset'], 0)
        self.assertNotIn('output', server.system.updates_state({'op': 'inspect', 'topic': 'updates'})['job'])
        (folder / 'log').unlink(); (folder / 'log').write_text('fresh\n')
        os.utime(folder / 'kind', ns=(1, 1))
        fresh = inspect(3, identity)['output']
        self.assertEqual((fresh['offset'], fresh['text'], fresh['id'] != identity), (0, 'fresh\n', True))
        for offset, identity in ((-1, ''), (True, ''), ('0', ''), (0, 'x'), (0, 5)):
            self.refused(lambda: inspect(offset, identity), 'unsupported')
        (folder / 'log').unlink(); (folder / 'log').symlink_to('/etc/passwd')
        self.assertEqual(inspect(0)['output'], {'id': '', 'offset': 0, 'next': 0, 'more': False, 'text': ''})

    def test_security_updates_only_where_the_package_manager_can_tell(self):
        for tools, name, expected in ((['dnf'], 'dnf', ['dnf', '-y', 'upgrade', '--security']), (['yum'], 'yum', ['yum', '-y', 'update', '--security']),
                                      (['zypper'], 'zypper', ['zypper', '--non-interactive', 'patch', '--category', 'security']),
                                      (['apt-get', 'unattended-upgrade'], 'apt', ['unattended-upgrade', '-v'])):
            server = self.server(tools)
            found = server.system.job_commands(name, str(server.root / 'bin' / tools[0]))
            self.assertEqual([os.path.basename(found['security'][0])] + found['security'][1:], expected, name)
        for tools, name in ((['apt-get'], 'apt'), (['pacman'], 'pacman'), (['apk'], 'apk'), (['zypper', 'transactional-update'], 'zypper')):
            server = self.server(tools)
            self.assertNotIn('security', server.system.job_commands(name, str(server.root / 'bin' / tools[0])), name)

    def test_reboot_is_tested_first_and_does_not_wait_for_updates(self):
        server = self.server(['apt-get', 'systemctl', 'shutdown', 'reboot'])
        os.symlink('/bin/sh', server.root / 'bin/sh')
        (server.root / 'proc/sys/kernel').mkdir(parents=True)
        (server.root / 'proc/sys/kernel/hostname').write_text('web1\n')
        started = []
        server.system.spawn = lambda launch, environment: started.append(launch)
        state = server.system.handle({'op': 'inspect', 'topic': 'reboot'})
        self.assertEqual((state['host'], state['requested'], 'busy' in state), ('web1', False, False))
        self.assertEqual(server.system.reboot_commands()[0], [str(server.root / 'bin/shutdown'), '-r', 'now'])
        (server.root / 'run/systemd/system').mkdir(parents=True)
        self.assertEqual(server.system.reboot_commands()[0], [str(server.root / 'bin/systemctl'), 'reboot'])
        state = server.system.handle({'op': 'inspect', 'topic': 'reboot'})
        request = {'op': 'apply', 'topic': 'reboot', 'snapshot': state['snapshot']}
        self.refused(lambda: server.system.handle(dict(request, snapshot='0' * 64, action={'kind': 'reboot'})), 'changed')
        for action in ({'kind': 'halt'}, {'kind': 'reboot', 'minutes': 7}, {'kind': 'reboot', 'minutes': True}, {'kind': 'poweroff', 'minutes': 5}, {'kind': 'cancel'}):
            self.refused(lambda action=action: server.system.handle(dict(request, action=action)), 'unsupported')
        self.assertEqual((state['delay'], state['scheduled'], state['off']), (True, False, False))
        tools = str(server.root / 'bin')
        later = server.system.handle(dict(request, action={'kind': 'reboot', 'minutes': 15}))
        self.assertEqual((started, later['requested'], later['planned']), ([[tools + '/shutdown', '-r', '+15']], False, 15))
        (server.root / 'run/systemd/shutdown').mkdir(parents=True)
        (server.root / 'run/systemd/shutdown/scheduled').write_text('MODE=reboot\n')
        self.assertTrue(server.system.handle({'op': 'inspect', 'topic': 'reboot'})['scheduled'])
        server.calls.clear()
        server.system.planned = None
        self.assertEqual(server.system.handle(dict(request, action={'kind': 'cancel'}))['planned'], -1)
        self.assertEqual(server.changes(), ['shutdown -c'])
        (server.root / 'run/systemd/shutdown/scheduled').unlink()
        started.clear()
        off = self.server(['systemctl', 'shutdown', 'poweroff'])
        os.symlink('/bin/sh', off.root / 'bin/sh')
        halted = []
        off.system.spawn = lambda launch, environment: halted.append(launch)
        gone = off.system.handle({'op': 'apply', 'topic': 'reboot', 'snapshot': off.system.reboot_state()['snapshot'], 'action': {'kind': 'poweroff'}})
        self.assertEqual((gone['requested'], gone['off']), (True, True))
        self.assertEqual(halted, [[str(off.root / 'bin/sh'), '-c', 'sleep 2; %s/shutdown -h now || %s/poweroff' % (str(off.root / 'bin'), str(off.root / 'bin'))]])
        plain = self.server(['systemctl', 'reboot'])
        (plain.root / 'run/systemd/system').mkdir(parents=True)
        self.assertFalse(plain.system.reboot_state()['delay'])
        self.refused(lambda: plain.system.handle({'op': 'apply', 'topic': 'reboot', 'snapshot': plain.system.reboot_state()['snapshot'],
                                                  'action': {'kind': 'reboot', 'minutes': 5}}), 'unsupported')
        server.system.manager_busy = lambda name: 'dpkg (77)'
        self.assertEqual(started, [])
        state = server.system.handle(dict(request, action={'kind': 'reboot'}))
        self.assertTrue(state['requested'])
        self.assertEqual(started, [[tools + '/sh', '-c', 'sleep 2; %s/systemctl reboot || %s/shutdown -r now || %s/reboot' % (tools, tools, tools)]])
        self.refused(self.server(['apt-get']).system.reboot_state, 'unsupported')
        bare = self.server(['reboot'])
        self.assertEqual((bare.system.reboot_commands(), bare.system.reboot_state()['requested']), ([[str(bare.root / 'bin/reboot')]], False))

    def test_requests_are_validated_and_the_helper_fits_the_transport(self):
        server = self.server(['apt-get'])
        self.refused(lambda: server.system.handle({'op': 'inspect', 'topic': 'accounts'}), 'unsupported')
        self.refused(lambda: server.system.handle({'op': 'apply', 'topic': 'updates', 'action': 'install'}), 'unsupported')
        source = (ROOT / 'src/server_system_remote.py').read_text()
        self.assertLessEqual(len(source.encode()) + 8192, 144 * 1024)
        self.assertEqual(REMOTE.source_code(), source)
        marker = b'NITO-ROOT-' + b'0' * 32 + b'\n'
        login = {'uid': 1000, 'user': 'a' * 32, 'port': 65535, 'client': '2001:db8::1', 'server': '2001:db8::2', 'session': '0' * 16}
        wrapper = REMOTE.privileged_wrapper(marker, login)
        self.assertLessEqual(len(wrapper.encode()) + 1024, 122880)
        self.assertTrue(wrapper.startswith('import base64,os,sys,zlib;'))
        probe = wrapper.replace('os.geteuid()==0 or sys.exit(127);', '', 1).replace(
            'exec(compile(', 'import hashlib;sys.stdout.write(hashlib.sha256(__nito_source__.encode()).hexdigest());(compile(', 1)
        result = subprocess.run([sys.executable, '-I', '-c', probe], capture_output=True, timeout=30)
        self.assertEqual((result.returncode, result.stdout), (0, marker + hashlib.sha256(source.encode()).hexdigest().encode()))
        self.assertNotIn('shell=True', source)
        for span, expected in (('22', (22, 22)), ('8000:8100', (8000, 8100)), ('1-65535', (1, 65535)), ('0', None), ('70000', None), ('9-8', None), ('22;id', None), (22, None)):
            self.assertEqual(REMOTE.port_range(span), expected)

class AutomaticUpdates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import base64
        import types
        import zlib
        library = base64.b64encode(zlib.compress((ROOT / 'src/server_system_remote.py').read_bytes(), 9))
        source = ("import base64,zlib\n_nito_entry=__name__\n__name__='nito_system'\n"
                  "exec(compile(zlib.decompress(base64.b64decode(" + repr(library) + ")),'<nito-system>','exec'))\n"
                  "__name__=_nito_entry\n" + (ROOT / 'src/server_updates_remote.py').read_text())
        cls.module = types.ModuleType('test_updates')
        cls.module.__nito_source__ = source
        exec(compile(source, '<nito>', 'exec'), cls.module.__dict__)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        server = self.server = Server(folder.name, ['apt-get', 'systemctl', 'unattended-upgrade'])
        for name in ('etc/systemd/system', 'run/systemd/system'):
            (server.root / name).mkdir(parents=True)
        server.answer('apt-get -s', APT)
        self.active = self.enabled = self.running = self.fail_once = False
        self.operations = []

        def run(args, data=None, timeout=20):
            if os.path.basename(args[0]) != 'systemctl':
                return server.run(args, data, timeout)
            op = args[1]
            self.operations.append(args[1:])
            if op == 'is-active':
                return (0 if self.active else 3), b'', b''
            if op == 'is-enabled':
                return (0 if self.enabled else 1), b'', b''
            if op == 'show':
                return 0, (b'activating' if self.running else b'inactive'), b''
            if op == 'enable':
                if self.fail_once:
                    self.fail_once = False
                    return 1, b'', b'not enabled'
                self.enabled = True
                self.active |= '--now' in args
            if op == 'disable':
                self.enabled = False
                self.active &= '--now' not in args
            if op == 'start':
                self.active = True
            if op == 'stop':
                self.active = False
            return 0, b'', b''

        self.system = self.module.System({}, folder.name, run, lambda p: p, programs=(str(server.root / 'bin'),), owner=os.getuid())
        self.system.manager_busy = lambda name: False
        self.jobs, self.commands = [], []
        self.system.start_job = lambda kind, args, *rest: self.jobs.append(kind)
        self.system.execute_update = self.commands.append
        self.settings = dict(self.module.DEFAULTS, kind='automatic', enabled=True)
        self.timer = server.root / 'etc/systemd/system/nito-updates.timer'

    def inspect(self):
        return self.system.handle(dict(op='inspect', topic='updates'))

    def apply(self, action, state=None):
        return self.system.handle(dict(op='apply', topic='updates', action=action, snapshot=(state or self.inspect())['snapshot']))

    def install(self):
        return self.apply(dict(kind='install_automatic'))

    def test_scoped_security(self):
        root = self.server.root
        (root/'etc/os-release').write_text('ID=debian\nVERSION_CODENAME=bookworm\n')
        (root/'bin/unattended-upgrade').unlink()
        state = self.install()
        self.assertTrue(state['can_security'])
        self.assertTrue(state['automatic']['can_security'])
        self.apply(dict(kind='security'))
        self.assertEqual(self.jobs, ['security'])
        runner = root/self.module.SECURITY_RUNNER
        self.assertEqual(runner.read_text(), self.module.source_code())
        self.assertEqual(runner.stat().st_mode & 0o077, 0)
        self.assertEqual(self.system.job_commands('apt', 'apt-get')['security'][-2:], [str(runner),'--security'])
        self.apply(dict(self.settings, security=True))
        lists = root/'var/lib/apt/lists'
        lists.mkdir(parents=True)
        prefix = 'deb.debian.org_debian-security_dists_bookworm-security_'
        index = lists/(prefix+'main_binary-arm64_Packages.lz4')
        index.touch()
        (lists/(prefix+'InRelease')).touch()
        details = 'Origin: Debian\nCodename: bookworm-security\nLabel: Debian-Security\nTrusted: yes\nFilename: ' + str(index)
        for unsafe in ('', details.replace('yes','no'), details.replace('Debian-Security','Debian'), details.replace('bookworm','trixie')):
            self.server.answer('apt-get indextargets',unsafe)
            with self.assertRaises(self.module.Error):
                self.system.automatic_run()
            self.assertFalse(any('upgrade' in cmd for cmd in self.commands))
        self.server.answer('apt-get indextargets',details)
        with self.assertRaises(self.module.Error):
            self.system.automatic_run()
        self.server.answer('apt-get -s','Inst nginx [1.22.1-9+deb12u11] (1.22.1-9+deb12u12 Debian-Security:12/oldstable-security [arm64])\n')
        self.system.automatic_run()
        last = self.commands[-1]
        self.assertEqual(last[-1], 'upgrade')
        self.assertIn('--no-remove',last)
        isolated = next(option.partition('=')[2] for option in last if option.startswith('Dir::State::lists='))
        self.assertFalse(os.path.exists(isolated))
        self.assertTrue(index.exists())
        self.assertTrue(self.inspect()['automatic']['last']['ok'])
        (root/'etc/os-release').write_text('ID=ubuntu\nVERSION_CODENAME=noble\n')
        self.assertEqual(self.system.security_suite(), ('Ubuntu','Ubuntu','noble-security'))
        with self.assertRaises(self.module.Error):
            self.system.security_run()
        (root/'etc/os-release').write_text('ID=unknown\n')
        with self.assertRaises(self.module.Error):
            self.system.security_run()

    def test_release_routes(self):
        root = self.server.root
        check = self.module.ReleaseUpgrade(str(root),os.getuid())
        binary = root/'usr/bin'
        binary.mkdir(parents=True)
        for name in ('apt-get','dpkg','apt-mark','dnf','do-release-upgrade','leapp','opensuse-migration-tool','zypper'):
            (binary/name).touch(mode=0o755)
        for distro,version,tool in [('ubuntu','24.04','do-release-upgrade'), ('fedora','43','dnf'), ('rhel','9.7','leapp'),
                                    ('almalinux','8.10','leapp'), ('ol','9','leapp'), ('cloudlinux','8.10','leapp'),
                                    ('opensuse-leap','15.6','opensuse-migration-tool'), ('sles','15.6','zypper')]:
            (root/'etc/os-release').write_text('ID=' + distro + '\nVERSION_ID="' + version + '"\n')
            result = check.plan()
            self.assertEqual((result['kind'],result['tool']),('upgrade',tool))
            self.assertRegex(result['stamp'],'^[0-9a-f]{64}$')
        for distro,kind in [('arch','rolling'),('gentoo','rolling'),('opensuse-tumbleweed','rolling'),('raspbian','pi'),
                            ('unknown','manual'),('rocky','manual')]:
            (root/'etc/os-release').write_text('ID=' + distro + '\n')
            self.assertEqual(check.plan()['kind'],kind)
        (root/'etc/os-release').write_text('ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n')
        self.assertEqual(check.plan()['kind'],'sources')
        (root/'proc/device-tree').mkdir(parents=True)
        (root/'proc/device-tree/model').write_bytes(b'Raspberry Pi 5 Model B Rev 1.0\0')
        self.assertEqual(self.inspect()['release'], {'kind':'pi'})
        (root/'proc/device-tree/model').unlink()
        (root/'etc/pve').mkdir()
        self.assertEqual(check.plan()['kind'],'proxmox')

    def test_release_start_messages(self):
        check = self.module.ReleaseUpgrade(str(self.server.root),os.getuid())
        module = self.module
        for tool, code, text in (('do-release-upgrade',1,'No new release was found for this server.'),
                                 ('dnf',100,'Install the available updates first.'),
                                 ('dnf',1,'dnf could not check for updates. See the output above.')):
            with mock.patch.object(module.subprocess,'call',return_value=code) as call, mock.patch.object(module.subprocess,'check_call') as started:
                with self.assertRaises(RuntimeError) as raised:
                    check.start(tool,'/usr/bin/'+tool,{'target':'44'},'s')
                self.assertEqual(str(raised.exception),text)
                started.assert_not_called()
                self.assertIn('-c' if tool=='do-release-upgrade' else 'check-update',call.call_args[0][0])
        with mock.patch.object(module.subprocess,'call',return_value=0), mock.patch.object(module.subprocess,'check_call') as started:
            check.start('do-release-upgrade','/usr/bin/do-release-upgrade',{},'s')
            started.assert_called_once_with(['/usr/bin/do-release-upgrade'])
        with mock.patch.object(module.subprocess,'call',return_value=0), mock.patch.object(module.subprocess,'check_call') as started, \
                mock.patch('builtins.input',return_value='no'):
            check.start('dnf','/usr/bin/dnf',{'target':'44'},'s')
            started.assert_called_once_with(['/usr/bin/dnf','system-upgrade','download','--releasever','44'])

    def test_debian_release(self):
        root = self.server.root
        (root/'etc/os-release').write_text('ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n')
        binary = root/'usr/bin'
        binary.mkdir(parents=True)
        for name in ('apt-get','dpkg','apt-mark'):
            (binary/name).touch(mode=0o755)
        for folder in ('etc/apt/sources.list.d','var/tmp','var/backups'):
            (root/folder).mkdir(parents=True)
        check = self.module.ReleaseUpgrade(str(root),os.getuid())
        src = root/'etc/apt/sources.list.d/debian.sources'
        original = ('Types: deb\nURIs: https://deb.debian.org/debian\nSuites: bookworm bookworm-updates\nComponents: main\n\n'
                    'Types: deb\nURIs: https://security.debian.org/debian-security\nSuites: bookworm-security\nComponents: main\n')
        for change in (original.replace('deb.debian.org','invalid.example'), original+'\nTrusted: yes\n',
                       original.replace('bookworm-updates','sid'), original.replace('bookworm-security','bookworm')):
            src.write_text(change)
            self.assertEqual(check.plan()['kind'],'sources')
        src.write_text(original)
        plan = check.plan()
        self.assertEqual(plan['target'],'Debian 13 (Trixie)')
        apt = check.program('apt-get')
        preview = b'Inst base-files [12.4] (13.8 Debian:13/stable [arm64])\n'
        with mock.patch.object(subprocess,'check_call') as calls, mock.patch.object(subprocess,'check_output') as output, \
                mock.patch.object(subprocess,'call') as refresh, mock.patch('builtins.input') as prompt, mock.patch('builtins.print'):
            output.side_effect = [b'',b'',b'',preview+b'Remv openssh-server [1]\n']
            with self.assertRaises(RuntimeError):
                check.debian(apt,plan['stamp'])
            prompt.assert_not_called()
            output.side_effect = [b'',b'',b'',preview]
            prompt.return_value = 'NO'
            with self.assertRaises(RuntimeError):
                check.debian(apt,plan['stamp'])
            self.assertEqual(src.read_text(), original)
            self.assertFalse(list((root/'var/backups').iterdir()))
            prompt.return_value = 'TRIXIE'
            output.side_effect = [b'',b'',b'',preview,preview+b'Remv sudo\n']
            with self.assertRaises(RuntimeError):
                check.debian(apt,plan['stamp'])
            self.assertEqual(src.read_text(),original)
            self.assertEqual(refresh.call_count,1)
            output.side_effect = [b'',b'',b'',preview,preview]
            check.debian(apt,plan['stamp'])
            self.assertEqual(src.read_text(),original.replace('bookworm','trixie'))
            self.assertEqual([x[0][0][-1] for x in calls.call_args_list[-3:]], ['upgrade','dist-upgrade','--audit'])
            self.assertEqual(check.plan()['kind'],'sources')

    def test_install_is_explicit_and_never_arms_the_timer(self):
        old = self.inspect()
        self.assertFalse(old['automatic']['installed'])
        self.assertEqual(old['automatic']['scheduler'], 'systemd')
        for action in (self.settings, dict(kind='install_automatic', reboot=True)):
            with self.assertRaises(self.module.Error):
                self.apply(action)
        self.assertFalse(self.timer.exists())
        state = self.install()
        self.assertTrue(state['automatic']['installed'])
        self.assertFalse(state['automatic']['enabled'] or state['automatic']['active'])
        self.assertFalse(self.enabled or self.active or self.commands or self.jobs)
        self.assertFalse(any(row[0] == 'enable' for row in self.operations))
        self.system.automatic_run()
        self.assertFalse(self.commands)
        with self.assertRaises(self.module.Error):
            self.install()
        self.apply(dict(kind='install'))
        self.assertEqual(self.jobs, ['install'])

    def test_cron_package_and_schedule(self):
        root = self.server.root
        (root / 'run/systemd/system').rmdir()
        self.assertEqual(self.inspect()['automatic']['package'], 'cron')
        with mock.patch.object(self.system, 'package_job', side_effect=OSError):
            with self.assertRaises(OSError):
                self.install()
        self.assertFalse((root / 'etc/nito-updates').exists())
        with mock.patch.object(self.system, 'package_job') as install:
            self.assertFalse(self.install()['automatic']['installed'])
            self.assertEqual(install.call_args[0][0:2], ('apt', 'install_automatic'))
            self.assertEqual(install.call_args[0][2][-2:], ['install', 'cron'])
        (root / 'bin/cron').touch()
        (root / 'etc/cron.d').mkdir()
        self.system.tools.clear()
        before = self.inspect()['automatic']
        self.assertTrue(before['installed'] and not before['enabled'])
        self.assertEqual(before['scheduler'], 'cron')
        cron = root / self.module.CRON
        with self.assertRaises(self.module.Error):
            self.apply(self.settings)
        self.assertFalse(cron.exists())
        (root / 'proc/123').mkdir(parents=True)
        (root / 'proc/123/comm').write_text('cron\n')
        (root / 'proc/123/cmdline').write_bytes(b'/usr/sbin/cron\0')
        on = self.apply(dict(self.settings, interval=168, weekday=7, time='05:15'))
        self.assertTrue(on['automatic']['active'])
        self.assertTrue(cron.read_bytes().startswith(b'15 5 * * 0 root /'))
        self.assertEqual(cron.stat().st_mode & 0o777, 0o644)
        with self.assertRaises(self.module.Error):
            self.apply(dict(kind='install'))
        self.apply(dict(self.settings, interval=6, time='15:55'))
        self.assertTrue(cron.read_bytes().startswith(b'55 3,9,15,21 * * * root /'))
        self.system.automatic_run()
        self.assertEqual([x[-1] for x in self.commands], ['update', 'upgrade'])
        with self.system.guard_schedule():
            self.assertTrue(self.inspect()['automatic']['running'])
        self.apply(dict(self.settings, enabled=False))
        self.assertFalse(cron.exists())
        cron.write_text('external\n')
        with self.assertRaises(self.module.Error):
            self.apply(self.settings)
        self.assertEqual(cron.read_text(), 'external\n')

    def test_openrc_crontab_preserves_other_entries(self):
        root = self.server.root
        (root / 'run/systemd/system').rmdir()
        for name in ['crontab', 'busybox', 'rc-update', 'rc-service']:
            (root / 'bin' / name).touch()
        (root / 'bin/crond').symlink_to('busybox')
        (root / 'etc/init.d').mkdir()
        (root / 'etc/init.d/crond').touch()
        (root / 'etc/cron.d').mkdir()
        original = b'# root\n15 * * * * run-parts /etc/periodic/hourly\n'
        table = [original]
        command = self.system.run

        def run(args, data=None, timeout=20):
            if os.path.basename(args[0]) == 'crontab':
                if args[1] == '-l':
                    return 0, table[0], b''
                self.assertEqual(args[1], '-')
                table[0] = data
                return 0, b'', b''
            if args[1:] == ['crond', 'start']:
                (root / 'proc/78').mkdir(parents=True)
                (root / 'proc/78/comm').write_text('crond')
                (root / 'proc/78/cmdline').write_bytes(b'crond\0')
            return command(args, data, timeout)

        self.system.run = run
        self.install()
        self.assertEqual(table[0], original)
        self.assertFalse(self.server.changes().count('rc-service crond start'))
        self.assertTrue(self.apply(self.settings)['automatic']['active'])
        self.assertIn('rc-update add crond default', self.server.calls)
        self.assertIn('rc-service crond start', self.server.calls)
        self.assertTrue(table[0].startswith(original + b'0 3 * * * /'))
        self.assertNotIn(b' root /', table[0])
        self.apply(dict(self.settings, interval=12, time='04:09'))
        self.assertTrue(table[0].startswith(original + b'9 4,16 * * * /'))
        self.assertEqual(table[0].count(b'runner.py'), 1)
        self.apply(dict(self.settings, enabled=False))
        self.assertEqual(table[0], original)
        table[0] += b'# incomplete'
        with self.assertRaises(self.module.Error):
            self.apply(self.settings)
        self.assertEqual(table[0], original + b'# incomplete')

    def test_packages_by_distribution(self):
        for manager, package in [('apt', 'cron'), ('dnf', 'cronie'), ('yum', 'cronie'), ('zypper', 'cronie'),
                                 ('microdnf', 'cronie'), ('pacman', 'cronie'), ('tdnf', 'cronie'), ('xbps', 'cronie'),
                                 ('apk', 'cronie cronie-openrc'), ('emerge', 'sys-process/cronie')]:
            with self.subTest(manager=manager), mock.patch.object(self.system, 'manager', return_value=(manager, 'tool')):
                name, args = self.system.cron_package()
                self.assertEqual(name, package)
                self.assertEqual(args[0], 'tool')
                self.assertEqual(args[-len(name.split()):], name.split())

    def test_schedule_blocks_install_but_allows_check_and_disable(self):
        self.install()
        old = self.inspect()
        self.assertFalse(old['automatic']['enabled'])
        on = self.apply(self.settings)
        self.assertTrue(on['automatic']['enabled'] and on['automatic']['active'])
        self.assertFalse(on['automatic']['reboot'])
        self.assertIn('03:00:00', self.timer.read_text())
        self.assertIn('WantedBy=timers.target', self.timer.read_text())
        self.assertEqual((self.server.root / 'etc/nito-updates/runner.py').read_text(), self.module.source_code())
        self.assertLess(len(self.module.source_code().encode()) + 8192, 144 * 1024)
        for action in ('install', 'security'):
            with self.assertRaises(self.module.Error) as refused:
                self.apply(dict(kind=action))
            self.assertEqual(refused.exception.code, 'blocked')
        with self.assertRaises(self.module.Error) as stale:
            self.apply(dict(kind='install'), old)
        self.assertEqual(stale.exception.code, 'changed')
        self.apply(dict(kind='check'))
        self.assertEqual(self.jobs, ['check'])
        self.running = True
        self.assertTrue(self.inspect()['automatic']['running'])
        with self.assertRaises(self.module.Error):
            self.apply(dict(self.settings, enabled=False))
        self.running = False
        off = self.apply(dict(self.settings, enabled=False))
        self.assertFalse(off['automatic']['enabled'] or self.active or self.enabled)
        self.apply(dict(kind='install'))
        self.apply(dict(kind='security'))
        self.assertEqual(self.jobs, ['check', 'install', 'security'])
        self.system.automatic_run()
        self.assertFalse(self.commands)

    def test_timer_validation_rollback_and_unowned_files(self):
        self.timer.write_text('external')
        with self.assertRaises(self.module.Error):
            self.install()
        self.assertEqual(self.timer.read_text(), 'external')
        self.timer.unlink()
        self.install()
        for bad in [dict(interval=7), dict(time='24:00'), dict(time='03:30\nUnit=other.service'),
                    dict(weekday=False), dict(reboot='yes'), dict(extra='x'), dict(enabled=1)]:
            with self.assertRaises(self.module.Error):
                self.apply(dict(self.settings, **bad))
        self.fail_once = True
        with self.assertRaises(self.module.Error):
            self.apply(self.settings)
        self.assertTrue(self.timer.exists() and not self.active and not self.enabled)
        self.apply(dict(self.settings, interval=168, weekday=7, time='05:15'))
        self.assertIn('Sun *-*-* 05:15:00', self.timer.read_text())
        self.fail_once = True
        with self.assertRaises(self.module.Error):
            self.apply(self.settings)
        self.assertTrue(self.active and self.enabled)
        self.assertIn('Sun *-*-* 05:15:00', self.timer.read_text())
        self.apply(dict(self.settings, interval=6, time='15:55'))
        self.assertIn('03,09,15,21:55:00', self.timer.read_text())
        self.apply(dict(self.settings, interval=12, time='10:45'))
        self.assertIn('10,22:45:00', self.timer.read_text())

    def test_no_systemd_and_no_lock_collision(self):
        (self.server.root / 'run/systemd/system').rmdir()
        self.assertTrue(self.inspect()['automatic']['supported'])
        with self.assertRaises(self.module.Error):
            self.apply(self.settings)
        self.apply(dict(kind='check'))
        with self.system.guard_schedule('package-start'):
            with self.assertRaises(self.module.Error):
                self.apply(dict(kind='install'))
        self.assertEqual(self.jobs, ['check'])

    def test_timer_uses_manager_and_reboots_only_when_approved(self):
        self.install()
        self.apply(self.settings)
        flag = self.server.root / 'run/reboot-required'
        flag.touch()
        self.system.automatic_run()
        self.assertEqual([x[-1] for x in self.commands], ['update', 'upgrade'])
        self.assertTrue(self.inspect()['automatic']['last']['ok'])
        reboot = ['--no-block', 'reboot']
        self.assertNotIn(reboot, self.operations)
        self.apply(dict(self.settings, security=True, reboot=True))
        flag.unlink()
        self.system.automatic_run()
        self.assertEqual(os.path.basename(self.commands[-1][0]), 'unattended-upgrade')
        self.assertNotIn(reboot, self.operations)
        flag.touch()
        self.system.manager_busy = lambda name: True
        with self.assertRaises(self.module.Error):
            self.system.automatic_run()
        self.assertFalse(self.inspect()['automatic']['last']['ok'])
        self.system.manager_busy = lambda name: False
        with mock.patch.object(self.system, 'execute_update', side_effect=OSError):
            with self.assertRaises(OSError):
                self.system.automatic_run()
        self.assertNotIn(reboot, self.operations)
        self.system.automatic_run()
        self.assertEqual(self.operations.count(reboot), 1)
        self.server.answer('apt-get -s', '')
        self.system.automatic_run()
        self.assertEqual(self.operations.count(reboot), 1)

if __name__ == '__main__':
    unittest.main()
