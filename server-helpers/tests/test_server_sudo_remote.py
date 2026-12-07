import importlib.util
import io
import json
import os
import pathlib
import shlex
import stat
import subprocess
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('server_sudo_remote', ROOT / 'src/server_sudo_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)
TRUSTED_PROGRAM = REMOTE.trusted_program

FAKE_SU = '''#!/bin/sh
shell=/bin/sh; command=
while [ $# -gt 0 ]; do
    case "$1" in
        -s) shell=$2; shift 2;;
        -c) command=$2; shift 2;;
        *) shift;;
    esac
done
[ -n "$NITO_FAKE_SILENT" ] && exit 1
printf 'Password: '
stty -echo 2>/dev/null
IFS= read -r answer
stty echo 2>/dev/null
printf '\\n'
[ "$answer" = 'Root fixture' ] || { echo 'su: Authentication failure'; exit 1; }
exec "$shell" -c "$command"
'''

class SudoTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.su = os.path.join(self.folder.name, 'su')
        with open(self.su, 'w') as file:
            file.write(FAKE_SU)
        os.chmod(self.su, 0o755)
        self.programs = {'su': self.su, 'sh': '/bin/sh', 'apt-get': '/usr/bin/apt-get'}
        self.patches = [patch.object(REMOTE, 'trusted_program', side_effect=lambda name: self.programs.get(name)),
                        patch.object(REMOTE.os, 'geteuid', return_value=1000),
                        patch.object(REMOTE, 'account', return_value='admin1')]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.folder.cleanup()

    def script(self, body):
        return patch.object(REMOTE, 'SCRIPT', 'user=$1; mark=$2\n' + body)

    def refused(self, code, call):
        with self.assertRaises(REMOTE.Error) as raised:
            call()
        self.assertEqual(raised.exception.code, code)
        return str(raised.exception)

    def test_state_reports_what_the_offer_needs(self):
        self.assertEqual(REMOTE.state(), {'ok': True, 'root': False, 'user': 'admin1', 'sudo': False, 'doas': False, 'su': True, 'manager': 'apt-get'})
        self.programs.update({'sudo': '/usr/bin/sudo', 'doas': '/usr/bin/doas'})
        del self.programs['su'], self.programs['apt-get']
        self.programs['pacman'] = '/usr/bin/pacman'
        state = REMOTE.state()
        self.assertEqual((state['sudo'], state['doas'], state['su'], state['manager']), (True, True, False, 'pacman'))
        with patch.object(REMOTE.os, 'geteuid', return_value=0):
            self.assertEqual((REMOTE.state()['root'], REMOTE.state()['user']), (True, ''))

    def test_install_runs_the_script_as_the_answer_of_su(self):
        with self.script('printf "%s START\\n%s got:%s\\n%s INSTALLED\\n%s OK\\n" "$mark" "$mark" "$user" "$mark" "$mark"'):
            self.assertEqual(REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'}), {'ok': True, 'installed': True, 'user': 'admin1'})
        with self.script('printf "%s START\\n%s OK\\n" "$mark" "$mark"'):
            self.assertEqual(REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})['installed'], False)

    def test_a_wrong_password_and_a_silent_su_are_told_apart(self):
        with self.script('printf "%s START\\n%s OK\\n" "$mark" "$mark"'):
            self.assertIn('not accepted', self.refused('denied', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'wrong'})))
            execve = os.execve
            with patch.object(REMOTE.os, 'execve', side_effect=lambda path, arguments, environment: execve(path, arguments, dict(environment, NITO_FAKE_SILENT='1'))), \
                    patch.object(REMOTE, 'PROMPT_SECONDS', 3):
                self.assertIn('did not ask', self.refused('denied', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})))

    def test_problems_of_the_script_become_plain_messages(self):
        for problem, words in (('nomanager', 'no package manager'), ('install', 'could not install sudo'), ('noinclude', '/etc/sudoers.d'),
                               ('invalid', 'taken back'), ('write', 'could not be set up'), ('nopassword', 'has no password on this server')):
            with self.script('printf "%s START\\n%s ERR ' + problem + '\\n" "$mark" "$mark"'):
                self.assertIn(words, self.refused('refused', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})))
        with self.script('printf "%s START\\n" "$mark"'):
            self.assertIn('could not be set up', self.refused('refused', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})))
        real = os.waitpid
        calls = []
        def slow(pid, options):
            calls.append(options)
            return (0, 0) if len(calls) < 3 and options == os.WNOHANG else real(pid, options)
        with self.script('printf "%s START\\n" "$mark"'), patch.object(REMOTE.os, 'waitpid', side_effect=slow):
            self.assertIn('could not be set up', self.refused('refused', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})))
        self.assertGreaterEqual(len(calls), 3)
        with self.script('printf "START\\nOK\\n"; printf "NITO-SUDO-guess OK\\n"; printf "%s START\\n" "$mark"'):
            self.refused('refused', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'}))

    def test_a_slow_package_manager_is_left_to_finish(self):
        proof = os.path.join(self.folder.name, 'finished')
        slow = "trap '' HUP\n" + 'printf "%s START\\n" "$mark"; sleep 3; : > ' + shlex.quote(proof) + '; printf "%s OK\\n" "$mark" 2>/dev/null'
        with self.script(slow), patch.object(REMOTE, 'TOTAL_SECONDS', 1):
            begun = time.monotonic()
            message = self.refused('uncertain', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'}))
            self.assertIn('continues on the server', message)
            self.assertLess(time.monotonic() - begun, 2.5)
            self.assertFalse(os.path.exists(proof))
        for _ in range(100):
            if os.path.exists(proof):
                break
            time.sleep(0.1)
        self.assertTrue(os.path.exists(proof))
        self.assertLess(REMOTE.SCRIPT.index("trap '' HUP"), REMOTE.SCRIPT.index('say START'))
        self.assertLess(REMOTE.PROMPT_SECONDS, REMOTE.TOTAL_SECONDS)
        self.assertLess(REMOTE.TOTAL_SECONDS, 70)

    def test_the_answer_does_not_wait_for_what_follows_the_verdict(self):
        with self.script('printf "%s START\\n%s OK\\n" "$mark" "$mark"; sleep 12'):
            begun = time.monotonic()
            self.assertEqual(REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})['ok'], True)
            self.assertLess(time.monotonic() - begun, 6)

    def test_a_program_behind_a_link_keeps_the_name_it_is_started_with(self):
        folder = os.path.realpath(self.folder.name)
        real = os.path.join(folder, 'busybox')
        with open(real, 'w') as file:
            file.write('#!/bin/sh\n')
        os.chmod(real, 0o755)
        os.symlink('busybox', os.path.join(folder, 'sh'))
        os.symlink('missing', os.path.join(folder, 'doas'))
        os.mkdir(os.path.join(folder, 'apk'))
        with open(os.path.join(folder, 'dnf'), 'w') as file:
            file.write('text\n')
        os.chmod(os.path.join(folder, 'dnf'), 0o644)
        checked = []
        def owned(path):
            checked.append(path)
            return True
        with patch.object(REMOTE, 'PROGRAM_DIRECTORIES', (os.path.join(folder, 'none'), folder)), patch.object(REMOTE, 'root_only', side_effect=owned):
            self.assertEqual(TRUSTED_PROGRAM('sh'), os.path.join(folder, 'sh'))
            self.assertEqual(checked, [os.path.join(folder, 'sh'), real])
            self.assertEqual(TRUSTED_PROGRAM('busybox'), real)
            self.assertIsNone(TRUSTED_PROGRAM('doas'))
            self.assertIsNone(TRUSTED_PROGRAM('apk'))
            self.assertIsNone(TRUSTED_PROGRAM('dnf'))
            self.assertIsNone(TRUSTED_PROGRAM('zypper'))
        for unsafe in (os.path.join(folder, 'sh'), real):
            with patch.object(REMOTE, 'PROGRAM_DIRECTORIES', (folder,)), patch.object(REMOTE, 'root_only', side_effect=lambda path: path != unsafe):
                self.assertIsNone(TRUSTED_PROGRAM('sh'), unsafe)

    def test_only_what_root_alone_can_change_is_trusted(self):
        root = os.stat('/')
        self.assertEqual(REMOTE.root_only('/'), root.st_uid == 0 and not root.st_mode & 0o022)
        if os.stat('/bin/sh').st_uid == 0 and os.stat('/usr').st_uid == 0:
            self.assertTrue(REMOTE.root_only(os.path.realpath('/bin/sh')))
        self.assertFalse(REMOTE.root_only(self.su))
        self.assertFalse(REMOTE.root_only('/nito-no-such-folder/su'))
        seen = {'/': (0, stat.S_IFDIR | 0o755), '/a': (0, stat.S_IFDIR | 0o755), '/a/open': (0, stat.S_IFREG | 0o775), '/a/tmp': (0, stat.S_IFDIR | 0o1777),
                '/a/tmp/su': (0, stat.S_IFREG | 0o755), '/a/su': (0, stat.S_IFREG | 0o4755), '/a/link': (0, stat.S_IFLNK | 0o777), '/a/theirs': (1000, stat.S_IFLNK | 0o777),
                '/a/other': (1000, stat.S_IFREG | 0o755)}
        def info(path, follow_symlinks=True):
            self.assertFalse(follow_symlinks)
            if path not in seen:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_uid=seen[path][0], st_mode=seen[path][1])
        with patch.object(REMOTE.os, 'stat', side_effect=info):
            self.assertTrue(REMOTE.root_only('/a/su'))
            self.assertTrue(REMOTE.root_only('/a/link'))
            self.assertFalse(REMOTE.root_only('/a/open'))
            self.assertFalse(REMOTE.root_only('/a/tmp/su'))
            self.assertFalse(REMOTE.root_only('/a/theirs'))
            self.assertFalse(REMOTE.root_only('/a/other'))
            self.assertFalse(REMOTE.root_only('/a/gone'))
            self.assertTrue(REMOTE.root_only('/'))
            seen['/'] = (1000, stat.S_IFDIR | 0o755)
            self.assertFalse(REMOTE.root_only('/'))

    def test_requests_that_cannot_work_change_nothing(self):
        with patch.object(REMOTE.pty, 'fork') as fork:
            for password in (None, '', 'a\nb', 'x' * 1025, 5):
                self.refused('denied', lambda: REMOTE.install({'op': 'install', 'sudoPassword': password}))
            with patch.object(REMOTE.os, 'geteuid', return_value=0):
                self.refused('refused', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'}))
            del self.programs['su']
            self.assertIn('su command', self.refused('unsupported', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})))
            self.programs['su'] = self.su
            del self.programs['apt-get']
            self.assertIn('no package manager', self.refused('refused', lambda: REMOTE.install({'op': 'install', 'sudoPassword': 'Root fixture'})))
            fork.assert_not_called()

    def test_account_names_that_are_unsafe_in_sudoers_are_refused(self):
        self.patches[2].stop()
        try:
            for name, safe in (('admin1', True), ('admin_2-x', True), ('odd.name', False), ('a b', False), ('%wheel', False), ('ALL', False), ('Admin', False), ('x' * 33, False)):
                with patch.object(REMOTE.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_name=name)):
                    if safe:
                        self.assertEqual(REMOTE.account(), name)
                    else:
                        self.refused('unsupported', REMOTE.account)
        finally:
            self.patches[2].start()

    def test_the_root_script_only_installs_sudo_and_writes_one_checked_file(self):
        script = REMOTE.SCRIPT
        for words in ('visudo -c -f "$new"', 'visudo -c >/dev/null',  'chmod 0440', '%s ALL=(ALL:ALL) ALL', '/etc/sudoers.d/90-nito-$user',
                      'apt-get -y -q install sudo', 'dnf -y -q install sudo', 'zypper --non-interactive --quiet install sudo',
                      'pacman -S --noconfirm --needed sudo', 'apk add --no-progress sudo', 'xbps-install -y sudo'):
            self.assertIn(words, script)
        self.assertIn('[ -f "$settings" ] || settings=/usr/etc/sudoers', script)
        for words in ('NOPASSWD', 'rm -rf', 'curl', 'wget', 'usermod', '>> /etc/sudoers'):
            self.assertNotIn(words, script)

    def test_an_account_without_a_password_is_not_set_up(self):
        script = REMOTE.SCRIPT
        start, end = script.index('shadow=/etc/shadow'), script.index('if ! command -v sudo')
        self.assertLess(script.index('say START'), start)
        self.assertLess(end, script.index('apt-get'))
        self.assertLess(end, script.index('mktemp'))
        check = script[start:end].replace('shadow=/etc/shadow', 'shadow=$3')
        shadow = os.path.join(self.folder.name, 'shadow')
        with open(shadow, 'w') as file:
            file.write('root:$6$salt$hash:19000:0:99999:7:::\nkeyonly:!:19000::::::\nlocked:!$6$salt$hash:19000::::::\nnologin:*:19000::::::\n'
                       'empty::19000::::::\nadmin1:$y$j9T$salt$hash:19000:0:99999:7:::\nadmin:$6$other$hash:19000::::::\n')
        def verdict(user, path=shadow):
            result = subprocess.run(['/bin/sh', '-c', 'user=$1; mark=$2; say() { printf "%s\\n" "$1"; }\n' + check + 'say CONTINUES', 'nito', user, 'mark', path],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            return result.stdout.strip(), result.returncode
        for user in ('keyonly', 'locked', 'nologin', 'empty'):
            self.assertEqual(verdict(user), ('ERR nopassword', 1), user)
        for user in ('admin1', 'admin', 'root', 'directory-user', 'adm'):
            self.assertEqual(verdict(user), ('CONTINUES', 0), user)
        self.assertEqual(verdict('keyonly', os.path.join(self.folder.name, 'missing')), ('CONTINUES', 0))

    def test_main_answers_one_request(self):
        def run(request):
            output = io.BytesIO()
            stdin = types.SimpleNamespace(buffer=io.BytesIO(request))
            stdout = types.SimpleNamespace(buffer=output)
            with patch.object(REMOTE.sys, 'stdin', stdin), patch.object(REMOTE.sys, 'stdout', stdout), patch.object(REMOTE.os, 'umask'), patch.object(REMOTE.resource, 'setrlimit'):
                REMOTE.main()
            return json.loads(output.getvalue())
        self.assertEqual(run(b'{"op":"inspect"}')['user'], 'admin1')
        self.assertEqual(run(b'{"op":"apply"}')['ok'], False)
        self.assertEqual(run(b'not json')['code'], 'denied')
        self.assertEqual(run(b'{"op":"install"}')['code'], 'denied')

if __name__ == '__main__':
    unittest.main()
