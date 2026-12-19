import base64
import importlib.util
import json
import os
import pathlib
import re
import struct
import tempfile
import unittest
from io import BytesIO
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('server_users_remote', ROOT / 'src/server_users_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)

def key(value=1, comment='fixture'):
    name = b'ssh-ed25519'
    raw = struct.pack('>I', len(name)) + name + struct.pack('>I', 32) + bytes([value]) * 32
    return 'ssh-ed25519 ' + base64.b64encode(raw).decode() + ' ' + comment

PASSWD = ('root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
          'admin1:x:1000:1000:Admin One,,,:/home/admin1:/bin/bash\nalice:x:1001:1001:Alice:/home/alice:/bin/sh\n'
          'Odd.Name:x:1002:1002::/home/odd:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n')
GROUP = ('root:x:0:\ndaemon:x:1:\nsudo:x:27:admin1\nadmin1:x:1000:\nalice:x:1001:\nodd:x:1002:\n'
         'team:x:1003:alice\nempty:x:1004:\nnogroup:x:65534:\n')
SHADOW = ('root:*:19000:0:99999:7:::\ndaemon:*:19000::::::\nadmin1:$6$salt$hash:19000::::::\n'
          'alice:!$6$salt$hash:19000::::::\nOdd.Name:!:19000::::::\nnobody:*:19000::::::\n')

class Server:
    def __init__(self, folder, login='admin1', sshd=True, include=True):
        self.root = pathlib.Path(folder)
        self.calls, self.refuse, self.active, self.config_ok, self.logged = [], set(), False, True, ''
        self.match_deny = {}
        self.match_existing = {}
        self.sshd_rules = lambda user: ''
        for name in ('etc/ssh/sshd_config.d', 'usr/sbin', 'bin', 'home', 'daemons'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.write('etc/passwd', PASSWD)
        self.write('etc/group', GROUP)
        self.write('etc/shadow', SHADOW)
        self.write('etc/shells', '# shells\n/bin/sh\n/bin/bash\nrelative\n/bin/bad shell\n')
        self.write('etc/login.defs', 'UID_MIN 1000\nGID_MIN\t1000\n')
        self.write('etc/ssh/sshd_config', ('Include /etc/ssh/sshd_config.d/*.conf\n' if include else '') + 'Port 22\nMatch User x\n  X11Forwarding no\n')
        self.write('usr/sbin/nologin', '')
        for tool in REMOTE.REQUIRED_PROGRAMS:
            self.write('bin/' + tool, '')
        if sshd:
            self.write('daemons/sshd', '')
        self.users = REMOTE.Users({'uid': 1000, 'user': login}, root=str(self.root), programs=(str(self.root / 'bin'),),
                                  run=self.run, trusted=lambda path: path, daemons=(str(self.root / 'daemons'),), owner=os.getuid(),
                                  daemon={'pid': None, 'config': '/etc/ssh/sshd_config'})
        self.reloads = []
        self.users.reload = lambda sshd: self.reloads.append(sshd) is None and self.reload_works
        self.reload_works = True

    def write(self, name, text):
        path = self.root / name
        path.write_text(text)
        path.chmod(0o644)

    def text(self, name):
        return (self.root / name).read_text()

    def lines(self, name):
        return [line.split(':') for line in self.text(name).splitlines()]

    def store(self, name, rows):
        self.write(name, ''.join(':'.join(row) + '\n' for row in rows))

    def membership(self, user, wanted):
        rows = self.lines('etc/group')
        for row in rows:
            members = [member for member in row[3].split(',') if member and member != user]
            row[3] = ','.join(members + ([user] if row[0] in wanted else []))
        self.store('etc/group', rows)

    def run(self, arguments, data=None, timeout=12):
        tool, rest = os.path.basename(arguments[0]), [value for value in arguments[1:] if value != '--']
        self.calls.append([tool] + arguments[1:] + ([data.decode()] if data else []))
        if tool in self.refuse:
            return 1, b'', b'refused by fixture \x1b[31m'
        if tool in ('who', 'loginctl'):
            return 0, self.logged.encode(), b''
        if tool == 'sshd':
            if rest[0] == '-t':
                return (0, b'', b'') if self.config_ok else (255, b'', b'bad configuration')
            dropin = self.root / 'etc/ssh/sshd_config.d/00-nito-users.conf'
            main = self.text('etc/ssh/sshd_config')
            found = 'DenyGroups nito-nossh' in main.split('Match')[0] or (main.startswith('Include') and dropin.exists())
            self.last_spec = dict(part.split('=', 1) for part in rest[-1].split(',')) if rest[0] == '-T' else {}
            user = self.last_spec.get('user')
            if user in self.match_existing and any(row[0] == user for row in self.lines('etc/passwd')):
                return 0, b'port 22\ndenygroups ' + self.match_existing[user].encode() + b'\n', b''
            if user in self.match_deny:
                return 0, b'port 22\ndenygroups ' + self.match_deny[user].encode() + b'\n', b''
            extra = self.sshd_rules(user).encode() if user else b''
            return 0, b'port 22\n' + (b'denygroups nito-nossh\n' if found and self.config_ok else b'') + extra, b''
        passwd, group, shadow = self.lines('etc/passwd'), self.lines('etc/group'), self.lines('etc/shadow')
        name = rest[-1] if rest else ''
        if tool == 'useradd':
            rest = [value for value in rest if value != '-m']
            options = dict(zip(rest[:-1][0::2], rest[:-1][1::2]))
            uid = str(max(int(row[2]) for row in passwd if int(row[2]) < 60000) + 1)
            passwd.append([name, 'x', uid, uid, options.get('-c', ''), '/home/' + name, options['-s']])
            group.append([name, 'x', uid, ''])
            shadow.append([name, '!', '19000', '', '', '', '', '', ''])
            self.store('etc/passwd', passwd)
            self.store('etc/group', group)
            self.store('etc/shadow', shadow)
            (self.root / 'home' / name).mkdir()
            if '-G' in options:
                self.membership(name, options['-G'].split(','))
        elif tool == 'usermod':
            options = dict(zip(rest[:-1][0::2], rest[:-1][1::2]))
            for row in passwd:
                if row[0] == name:
                    row[4], row[6] = options.get('-c', row[4]), options.get('-s', row[6])
            self.store('etc/passwd', passwd)
            if '-G' in options:
                self.membership(name, [value for value in options['-G'].split(',') if value])
        elif tool == 'userdel':
            self.store('etc/passwd', [row for row in passwd if row[0] != name])
            self.store('etc/shadow', [row for row in shadow if row[0] != name])
            self.store('etc/group', [row for row in group if row[0] != name])
            self.membership(name, [])
        elif tool == 'groupadd':
            gid = '900' if '-r' in rest else str(max(int(row[2]) for row in group if int(row[2]) < 60000) + 1)
            self.store('etc/group', group + [[name, 'x', gid, '']])
        elif tool == 'groupdel':
            self.store('etc/group', [row for row in group if row[0] != name])
        elif tool == 'chpasswd':
            account, secret = data.decode().rstrip('\n').split(':', 1)
            for row in shadow:
                if row[0] == account:
                    row[1] = '$6$new$' + str(len(secret))
            self.store('etc/shadow', shadow)
        elif tool == 'passwd':
            for row in shadow:
                if row[0] == name:
                    row[1] = '!' + row[1] if rest[0] == '-l' else row[1].lstrip('!')
            self.store('etc/shadow', shadow)
        return 0, b'', b''

    def apply(self, **action):
        return self.users.apply({'op': 'apply', 'snapshot': self.users.state()['snapshot'], 'action': action})

    def user(self, name):
        return next((user for user in self.users.state()['users'] if user['name'] == name), None)

    def save(self, name, **changes):
        current = self.user(name)
        action = {'kind': 'save_user', 'name': name, 'new': current is None, 'full_name': current['full_name'] if current else '',
                  'shell': current['shell'] if current else '/bin/sh', 'groups': current['groups'] if current else [],
                  'ssh': current['ssh'] if current else True}
        action.update(changes)
        return self.apply(**action)

def owned_by_new_account(uid=1003):
    real = os.fstat

    def fstat(fd):
        info = real(fd)
        if not REMOTE.stat.S_ISDIR(info.st_mode):
            return info
        return type('Info', (), {'st_uid': uid, 'st_mode': info.st_mode})()
    return patch.multiple(REMOTE.os, fstat=fstat, fchown=lambda *arguments: None)

class UsersTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def server(self, **options):
        return Server(self.folder.name, **options)

    def refused(self, code, call):
        with self.assertRaises(REMOTE.Error) as raised:
            call()
        self.assertEqual(raised.exception.code, code)
        return raised.exception

    def test_state_lists_accounts_groups_and_capabilities(self):
        server = self.server()
        state = server.users.state()
        users = {user['name']: user for user in state['users']}
        self.assertEqual(list(users), ['root', 'daemon', 'admin1', 'alice', 'Odd.Name', 'nobody'])
        self.assertEqual(users['admin1'], {'name': 'admin1', 'uid': 1000, 'full_name': 'Admin One', 'home': '/home/admin1',
                                           'shell': '/bin/bash', 'primary_group': 'admin1', 'groups': ['sudo'], 'password': 'set',
                                           'ssh': True, 'system': False, 'protected': True, 'editable': True, 'online': False})
        (server.root / 'bin/who').write_text('')
        server.logged = 'admin1   pts/0        2026-11-27 19:02 (198.51.100.7)\nalice    pts/1        2026-11-27 19:10 (198.51.100.9)\n'
        self.assertEqual([user['name'] for user in server.users.state()['users'] if user['online']], ['admin1', 'alice'])
        (server.root / 'bin/who').unlink()
        (server.root / 'bin/loginctl').write_text('')
        server.logged = ' 1001 alice no running\n'
        self.assertEqual([user['name'] for user in server.users.state()['users'] if user['online']], ['alice'])
        (server.root / 'bin/loginctl').unlink()
        server.calls.clear()
        self.assertEqual([users[name]['password'] for name in ('root', 'alice', 'Odd.Name')], ['none', 'locked', 'none'])
        self.assertTrue(users['root']['protected'] and users['daemon']['system'] and users['nobody']['system'])
        self.assertFalse(users['alice']['protected'] or users['alice']['system'] or users['Odd.Name']['editable'])
        groups = {group['name']: group for group in state['groups']}
        self.assertEqual([name for name, group in groups.items() if group['removable']], ['empty'])
        self.assertTrue(groups['sudo']['admin'] and groups['sudo']['system'] and not groups['team']['admin'])
        self.assertEqual(state['shells'], ['/bin/sh', '/bin/bash', '/usr/sbin/nologin'])
        self.assertEqual(sorted(state), ['groups', 'ok', 'shells', 'snapshot', 'user', 'users'])
        self.assertEqual(state['user'], 'admin1')
        self.assertEqual(server.calls, [])
        server.write('etc/shadow', SHADOW.replace('alice:!$6$salt$hash', 'alice:'))
        self.assertEqual(server.user('alice')['password'], 'empty')
        self.assertNotEqual(server.users.state()['snapshot'], state['snapshot'])

    def test_every_function_must_be_available(self):
        for missing in (('usermod',), ('chpasswd',), ('passwd',), ('useradd', 'groupdel'), REMOTE.REQUIRED_PROGRAMS):
            with self.subTest(missing=missing):
                server = Server(tempfile.mkdtemp(dir=self.folder.name))
                for name in missing:
                    (server.root / 'bin' / name).unlink()
                error = self.refused('unsupported', server.users.state)
                self.assertIn('not all of its functions', str(error))
                self.assertEqual(error.detail, ', '.join(name for name in REMOTE.REQUIRED_PROGRAMS if name in missing))
                self.refused('unsupported', lambda: server.apply(kind='create_group', name='crew'))
                self.assertEqual(server.calls, [])
        server = Server(tempfile.mkdtemp(dir=self.folder.name))
        for name in ('useradd', 'usermod', 'userdel', 'groupadd', 'groupdel'):
            (server.root / 'bin' / name).unlink()
        for name in ('adduser', 'deluser', 'addgroup', 'delgroup'):
            server.write('bin/' + name, '')
        self.assertEqual(self.refused('unsupported', server.users.state).detail, 'useradd, usermod, userdel, groupadd, groupdel')
        server.write('bin/apk', '')
        self.assertEqual(self.refused('unsupported', server.users.state).detail, 'useradd, usermod, userdel, groupadd, groupdel (apk add shadow)')
        untrusted = self.server()
        untrusted.users.trusted = lambda path: REMOTE.fail('unsafe') if path.endswith('/usermod') else path
        self.assertEqual(self.refused('unsupported', untrusted.users.state).detail, 'usermod')

    def test_only_an_sshd_with_the_default_configuration_is_served(self):
        for daemon in (None, {'pid': 5, 'config': None}, {'pid': 5, 'config': '/etc/ssh/other_config'}, {'pid': 5, 'config': 'sshd_config'},
                       {'pid': 5, 'config': '/etc/ssh/sshd_config.d/x.conf'}, {}):
            with self.subTest(daemon=daemon):
                server = Server(tempfile.mkdtemp(dir=self.folder.name))
                server.users.daemon = daemon
                error = self.refused('unsupported', server.users.state)
                self.assertIn('/etc/ssh/sshd_config', str(error))
                self.refused('unsupported', lambda: server.users.apply({'op': 'apply', 'snapshot': '0' * 64,
                                                                        'action': {'kind': 'create_group', 'name': 'crew'}}))
                self.assertEqual(server.calls, [])
        self.assertEqual(self.refused('unsupported', lambda: Server(tempfile.mkdtemp(dir=self.folder.name), sshd=False).users.state()).code, 'unsupported')
        server = self.server()
        server.users.daemon = {'pid': 5, 'config': '/etc/ssh/../ssh/sshd_config'}
        self.assertTrue(server.users.state()['ok'])

    def test_daemon_configuration_is_read_from_the_command_line(self):
        config = REMOTE.daemon_config
        default = '/etc/ssh/sshd_config'
        for raw, expected in ((b'/usr/sbin/sshd\0-D\0', default), (b'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\0', default),
                              (b'sshd: /usr/sbin/sshd -D -e -p 2222 -o LogLevel=DEBUG [listener] 1 of 10-100 startups', default),
                              (b'/usr/sbin/sshd\0-D\0-f\0/opt/sshd.conf\0', '/opt/sshd.conf'), (b'/usr/sbin/sshd\0-f/opt/sshd.conf\0', '/opt/sshd.conf'),
                              (b'sshd: /usr/sbin/sshd -f /opt/my.conf -D [listener] 0 of 10-100 startups', '/opt/my.conf'),
                              (b'/usr/sbin/sshd\0-E\0/var/log/f.log\0-o\0Port=22\0', default), (b'/usr/sbin/sshd\0-D\0-f\0', None),
                              (b'/usr/sbin/sshd\0-Df\0/opt/x\0', None), (b'/usr/sbin/sshd\0extra\0', None), (b'sshd: admin [priv]\0', None),
                              (b'sshd-session: admin@pts/0\0', None), (b'sshd: /usr/sbin/sshd -D "unterminated [listener]', None),
                              (b'/usr/sbin/dropbear\0-F\0', None), (b'', None)):
            with self.subTest(raw=raw):
                self.assertEqual(config(raw), expected)

    def test_serving_daemon_is_the_top_openssh_ancestor(self):
        proc = pathlib.Path(self.folder.name) / 'proc'

        def process(pid, parent, program, cmdline):
            folder = proc / str(pid)
            folder.mkdir(parents=True)
            (folder / 'stat').write_text('%d (na me) x) S %d 1 1 0' % (pid, parent))
            (folder / 'cmdline').write_bytes(cmdline)
            (folder / 'exe').symlink_to(program)
        process(40, 30, '/usr/bin/python3', b'python3\0')
        process(30, 20, '/usr/bin/sudo', b'sudo\0')
        process(20, 12, '/bin/sh', b'sh\0')
        process(12, 11, '/usr/lib/openssh/sshd-session', b'sshd-session: admin@notty\0')
        process(11, 10, '/usr/lib/openssh/sshd-session', b'sshd-session: admin [priv]\0')
        process(10, 1, '/usr/sbin/sshd', b'sshd: /usr/sbin/sshd -D -f /opt/alt.conf [listener] 0 of 10-100 startups\0')
        with patch.object(REMOTE.os, 'getpid', return_value=40):
            self.assertEqual(REMOTE.serving_daemon(str(proc)), {'pid': 10, 'config': '/opt/alt.conf'})
        (proc / '10/cmdline').write_bytes(b'/usr/sbin/sshd\0-D\0')
        with patch.object(REMOTE.os, 'getpid', return_value=40):
            self.assertEqual(REMOTE.serving_daemon(str(proc)), {'pid': 10, 'config': '/etc/ssh/sshd_config'})
        (proc / '11/stat').write_text('11 (sshd-session) S 1 1 1 0')
        with patch.object(REMOTE.os, 'getpid', return_value=40):
            self.assertEqual(REMOTE.serving_daemon(str(proc)), {'pid': 11, 'config': None})
        (proc / '20/stat').write_text('20 (sh) S 1 1 1 0')
        with patch.object(REMOTE.os, 'getpid', return_value=40):
            self.assertIsNone(REMOTE.serving_daemon(str(proc)))
        with patch.object(REMOTE.os, 'getpid', return_value=99):
            self.assertIsNone(REMOTE.serving_daemon(str(proc)))

    def test_account_files_must_be_safe(self):
        server = self.server()
        (server.root / 'etc/passwd').chmod(0o666)
        self.refused('unsupported', server.users.state)
        (server.root / 'etc/passwd').chmod(0o644)
        (server.root / 'etc/shadow').unlink()
        (server.root / 'etc/shadow').symlink_to(server.root / 'etc/passwd')
        self.refused('unsupported', server.users.state)
        other = Server(tempfile.mkdtemp(dir=self.folder.name))
        other.users.owner = os.getuid() + 1
        self.refused('unsupported', other.users.state)

    def test_create_user_with_groups_password_and_key(self):
        server = self.server()
        with owned_by_new_account():
            state = server.save('bob', full_name='Bob Example', shell='/bin/bash', groups=['team', 'empty'], password='pass word', key=key())
        bob = next(user for user in state['users'] if user['name'] == 'bob')
        self.assertEqual((bob['full_name'], bob['shell'], bob['groups'], bob['password'], bob['ssh']),
                         ('Bob Example', '/bin/bash', ['empty', 'team'], 'set', True))
        self.assertEqual(server.calls[0], ['useradd', '-m', '-c', 'Bob Example', '-s', '/bin/bash', '-G', 'empty,team', '--', 'bob'])
        self.assertEqual(server.calls[1], ['chpasswd', 'bob:pass word\n'])
        keys = server.root / 'home/bob/.ssh/authorized_keys'
        self.assertEqual(keys.read_text(), key() + '\n')
        self.assertEqual((keys.stat().st_mode & 0o777, keys.parent.stat().st_mode & 0o777), (0o600, 0o700))
        self.assertFalse(any('pass word' in value for call in server.calls for value in call[:-1]))

    def test_failed_later_step_removes_the_new_account(self):
        server = self.server()
        server.refuse.add('chpasswd')
        error = self.refused('refused', lambda: server.save('bob', password='secret'))
        self.assertIn('removed again', str(error))
        self.assertNotIn('\x1b', error.detail)
        self.assertEqual(server.calls[-1], ['userdel', '-r', '--', 'bob'])
        self.assertIsNone(server.user('bob'))
        server.refuse = {'useradd'}
        self.assertEqual(self.refused('refused', lambda: server.save('carol')).detail, 'refused by fixture  [31m')
        self.assertNotIn('userdel', [call[0] for call in server.calls[-1:]])

    def test_existing_home_folder_blocks_a_new_account_and_is_kept(self):
        server = self.server()
        kept = server.root / 'home/bob'
        kept.mkdir()
        (kept / 'notes.txt').write_text('from the earlier bob')
        error = self.refused('refused', lambda: server.save('bob', password='secret', key=key()))
        self.assertIn('home folder', str(error))
        self.assertEqual(server.calls, [])
        self.assertEqual((kept / 'notes.txt').read_text(), 'from the earlier bob')
        self.assertIsNone(server.user('bob'))
        (server.root / 'etc/default').mkdir(parents=True, exist_ok=True)
        (server.root / 'etc/default/useradd').write_text('SHELL=/bin/sh\nHOME=/srv/people\n')
        (server.root / 'srv/people/carol').mkdir(parents=True)
        self.assertIn('home folder', str(self.refused('refused', lambda: server.save('carol'))))

    def test_modify_user_sends_only_what_changed(self):
        server = self.server()
        server.save('alice')
        self.assertEqual(server.calls, [])
        server.save('alice', full_name='Alice A')
        server.save('alice', shell='/bin/bash', groups=['empty'])
        self.assertEqual(server.calls, [['usermod', '-c', 'Alice A', '--', 'alice'], ['usermod', '-s', '/bin/bash', '-G', 'empty', '--', 'alice']])
        server.save('alice', groups=[])
        self.assertEqual(server.calls[-1], ['usermod', '-G', '', '--', 'alice'])
        self.assertEqual(server.user('alice')['groups'], [])
        server.write('etc/passwd', server.text('etc/passwd').replace('/home/alice:/bin/bash', '/home/alice:/opt/odd'))
        server.save('alice', groups=['team'])
        self.assertEqual(server.calls[-1], ['usermod', '-G', 'team', '--', 'alice'])
        self.refused('invalid', lambda: server.save('alice', shell='/opt/other'))

    def test_password_and_lock(self):
        server = self.server()
        server.save('alice', locked=False)
        self.assertEqual((server.calls, server.user('alice')['password']), ([['passwd', '-u', 'alice']], 'set'))
        server.save('alice', locked=True)
        self.assertEqual((server.calls[-1], server.user('alice')['password']), (['passwd', '-l', 'alice'], 'locked'))
        server.calls.clear()
        server.save('alice', locked=True)
        server.save('alice', locked=None)
        self.assertEqual(server.calls, [])
        server.save('alice', password='new secret', locked=True)
        self.assertEqual(server.calls, [['chpasswd', 'alice:new secret\n'], ['passwd', '-l', 'alice']])

    def test_ssh_block_uses_one_group_and_one_rule(self):
        server = self.server()
        state = server.save('alice', ssh=False)
        alice = next(user for user in state['users'] if user['name'] == 'alice')
        self.assertEqual((alice['ssh'], alice['groups']), (False, ['team']))
        self.assertNotIn('nito-nossh', [group['name'] for group in state['groups']])
        dropin = server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf'
        self.assertEqual(dropin.read_text(), REMOTE.BLOCK)
        self.assertEqual(dropin.stat().st_mode & 0o777, 0o600)
        self.assertEqual([call[0] for call in server.calls], ['groupadd', 'sshd', 'sshd', 'sshd', 'sshd', 'usermod', 'sshd', 'sshd'])
        self.assertIn('user=alice,host=localhost,addr=192.0.2.1', server.calls[-1])
        self.assertEqual(server.calls[0], ['groupadd', '-r', 'nito-nossh'])
        self.assertEqual(server.calls[-3], ['usermod', '-G', 'nito-nossh,team', '--', 'alice'])
        server.calls.clear()
        server.save('bob', ssh=False)
        self.assertEqual([call[0] for call in server.calls if call[0] != 'sshd'], ['useradd'])
        self.assertEqual([call for call in server.calls if call[0] == 'useradd'][-1][-3:], ['nito-nossh', '--', 'bob'])
        server.save('alice', ssh=True, groups=['team'])
        self.assertEqual(([call for call in server.calls if call[0] == 'usermod'][-1], server.user('alice')['ssh']), (['usermod', '-G', 'team', '--', 'alice'], True))
        self.assertEqual(dropin.read_text(), REMOTE.BLOCK)

    def test_ssh_block_without_include_goes_first_in_the_main_file(self):
        server = self.server(include=False)
        original = server.text('etc/ssh/sshd_config')
        server.save('alice', ssh=False)
        self.assertEqual(server.text('etc/ssh/sshd_config'), REMOTE.BLOCK + original)
        self.assertFalse((server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf').exists())
        self.assertEqual([name for name in os.listdir(server.root / 'etc/ssh') if '.nito-' in name], [])

    def test_a_block_the_listener_cannot_reload_is_taken_back(self):
        server = self.server()
        server.reload_works = False
        self.refused('unsupported', lambda: server.save('alice', ssh=False))
        self.assertFalse((server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf').exists())
        self.assertTrue(server.user('alice')['ssh'])
        self.assertNotIn('usermod', [call[0] for call in server.calls])

    def test_a_match_block_of_the_account_itself_stops_the_block(self):
        server = self.server()
        server.match_deny['alice'] = 'unrelated-denied-group'
        self.refused('unsupported', lambda: server.save('alice', ssh=False))
        self.assertNotIn('usermod', [call[0] for call in server.calls])
        self.assertTrue(server.user('alice')['ssh'])
        server.save('bob', ssh=False)
        self.assertFalse(server.user('bob')['ssh'])
        self.refused('unsupported', lambda: server.save('alice', ssh=False))
        server.membership('alice', ['team', 'nito-nossh'])
        self.assertTrue(server.user('alice')['ssh'])
        self.assertFalse(server.user('bob')['ssh'])
        server.match_deny['carol'] = 'other'
        self.refused('unsupported', lambda: server.save('carol', ssh=False))
        self.assertNotIn('useradd', [call[0] for call in server.calls if call[-1] == 'carol'])
        server.match_existing['dave'] = 'other'
        self.refused('refused', lambda: server.save('dave', ssh=False))
        self.assertIsNone(server.user('dave'))
        self.assertIn(['userdel', '-r', '--', 'dave'], server.calls)

    def test_own_account_keeps_the_groups_its_ssh_login_needs(self):
        server = self.server()
        server.write('etc/group', server.text('etc/group') + 'ssh-access:x:1500:admin1\nextra:x:1501:admin1\n')
        server.sshd_rules = lambda user: 'allowgroups ssh-access\n'
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo', 'extra']))
        self.assertNotIn('usermod', [call[0] for call in server.calls])
        self.assertEqual(server.user('admin1')['groups'], ['extra', 'ssh-access', 'sudo'])
        server.save('admin1', groups=['sudo', 'ssh-access'])
        self.assertEqual(server.user('admin1')['groups'], ['ssh-access', 'sudo'])
        server.save('alice', groups=[])
        server.sshd_rules = lambda user: 'denygroups team\n' if 'admin1' in next(row for row in server.lines('etc/group') if row[0] == 'team')[3] else ''
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo', 'ssh-access', 'team']))
        self.assertEqual(server.user('admin1')['groups'], ['ssh-access', 'sudo'])
        server.sshd_rules = lambda user: 'denyusers admin1@10.0.0.1\n'
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo']))

    def test_match_rules_are_read_for_this_connection(self):
        server = self.server()
        server.users.login.update({'client': '198.51.100.7', 'server': '192.0.2.11', 'port': '2222'})
        self.assertEqual(server.users.spec('admin1'), 'user=admin1,host=198.51.100.7,addr=198.51.100.7,laddr=192.0.2.11,lport=2222')
        server.users.login.update({'client': 'bad', 'server': '', 'port': ''})
        self.assertEqual(server.users.spec('admin1'), 'user=admin1,host=localhost,addr=192.0.2.1')
        server.users.login.update({'client': '198.51.100.7', 'server': '192.0.2.11', 'port': '22'})
        server.write('etc/group', server.text('etc/group') + 'ssh-access:x:1500:admin1\n')
        server.sshd_rules = lambda user: 'allowgroups ' + ('ssh-access' if server.last_spec.get('addr') == '198.51.100.7' else 'sudo') + '\n'
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo']))
        self.assertEqual(server.user('admin1')['groups'], ['ssh-access', 'sudo'])
        server.sshd_rules = lambda user: ''
        main = server.text('etc/ssh/sshd_config')
        server.write('etc/ssh/sshd_config', main + 'Match User alice Address 198.51.100.0/24\n    DenyGroups unrelated-denied-group\n')
        self.refused('unsupported', lambda: server.save('alice', ssh=False))
        self.assertNotIn('usermod', [call[0] for call in server.calls])
        server.write('etc/ssh/sshd_config', main)
        server.save('alice', ssh=False)
        self.assertFalse(server.user('alice')['ssh'])
        server.write('etc/ssh/sshd_config.d/50-local.conf', 'Match Address 10.0.0.0/8\n    DenyGroups other\n')
        self.assertTrue(server.user('alice')['ssh'])
        server.write('etc/ssh/sshd_config.d/50-local.conf', 'Match Address 10.0.0.0/8\n    PasswordAuthentication no\nMatch all\nDenyGroups x\n')
        self.assertFalse(server.user('alice')['ssh'])

    def test_an_unreadable_sudoers_file_keeps_every_own_group(self):
        server = self.server()
        server.write('etc/group', server.text('etc/group') + 'deployers:x:1500:admin1\n')
        server.write('etc/sudoers', '@include /etc/company-sudoers\n')
        server.write('etc/company-sudoers', '%deployers ALL=(ALL:ALL) ALL\n')
        real = os.open
        def failing(path, *more, **options):
            if str(path).endswith('company-sudoers'):
                raise OSError(5, 'Input/output error')
            return real(path, *more, **options)
        with patch.object(REMOTE.os, 'open', failing):
            server.users.admin_groups()
            self.assertFalse(server.users.admin_complete)
            self.refused('blocked', lambda: server.save('admin1', groups=['sudo']))
        self.assertEqual(server.user('admin1')['groups'], ['deployers', 'sudo'])
        (server.root / 'etc/company-sudoers').unlink()
        (server.root / 'etc/company-sudoers').symlink_to(server.root / 'etc/sudoers')
        server.users.admin_groups()
        self.assertFalse(server.users.admin_complete)
        (server.root / 'etc/company-sudoers').unlink()
        server.write('etc/company-sudoers', '%deployers ALL=(ALL:ALL) ALL\n')
        server.users.admin_groups()
        self.assertTrue(server.users.admin_complete)

    def test_administrator_groups_of_included_sudoers_files(self):
        server = self.server()
        server.write('etc/group', server.text('etc/group') + 'deployers:x:1500:admin1\nother:x:1501:admin1\n')
        server.write('etc/sudoers', '@include /etc/company-sudoers\n#includedir rules.d\n')
        server.write('etc/company-sudoers', '%deployers ALL=(ALL:ALL) ALL\n')
        (server.root / 'etc/rules.d').mkdir()
        server.write('etc/rules.d/ops', '%ops ALL=(ALL) ALL\n')
        server.write('etc/rules.d/skip.conf', '%skipped ALL=(ALL) ALL\n')
        admin = server.users.admin_groups()
        self.assertTrue({'deployers', 'ops'} <= admin and 'skipped' not in admin and server.users.admin_complete)
        self.assertTrue(next(group for group in server.users.state()['groups'] if group['name'] == 'deployers')['admin'])
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo', 'other']))
        server.save('admin1', groups=['sudo', 'deployers'])
        server.write('etc/sudoers', '@include /etc/missing-sudoers\n')
        server.users.admin_groups()
        self.assertFalse(server.users.admin_complete)
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo']))
        server.save('admin1', groups=['sudo', 'deployers', 'other'])
        server.write('etc/sudoers', '@include /etc/sudoers.%h\n')
        server.users.admin_groups()
        self.assertFalse(server.users.admin_complete)

    def test_blocking_one_account_never_blocks_other_members_of_the_group(self):
        server = self.server()
        server.write('etc/group', server.text('etc/group') + 'nito-nossh:x:990:admin1\n')
        self.refused('refused', lambda: server.save('alice', ssh=False))
        self.assertFalse((server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf').exists())
        self.assertNotIn('usermod', [call[0] for call in server.calls])

    def test_groups_of_sudo_and_doas_rules_are_administrator_groups(self):
        server = self.server()
        server.write('etc/group', server.text('etc/group') + 'ops:x:1500:admin1\nwheelers:x:1501:\n')
        (server.root / 'etc/sudoers.d').mkdir(exist_ok=True)
        server.write('etc/sudoers.d/ops', '# %notagroup in a comment\n%ops ALL=(ALL:ALL) ALL\n')
        server.write('etc/doas.conf', 'permit persist :wheelers as root\n')
        groups = {group['name']: group for group in server.users.state()['groups']}
        self.assertTrue(groups['ops']['admin'] and groups['wheelers']['admin'] and not groups['ops']['removable'])
        self.assertNotIn('notagroup', server.users.read_now['admin'])
        self.refused('blocked', lambda: server.save('admin1', groups=['sudo']))

    def test_full_name_change_keeps_office_and_phone(self):
        server = self.server()
        server.write('etc/passwd', server.text('etc/passwd').replace('alice:x:1001:1001:', 'alice:x:1001:1001:Alice A,Room 4,555-1234,,:'))
        server.save('alice', full_name='Alice B')
        self.assertIn(['usermod', '-c', 'Alice B,Room 4,555-1234,,', '--', 'alice'], server.calls)

    def test_a_lock_that_fails_after_a_new_password_is_reported(self):
        server = self.server()
        server.refuse = {'passwd', 'usermod'}
        self.refused('uncertain', lambda: server.save('alice', password='new secret', locked=True))
        self.assertEqual([call[0] for call in server.calls][-2:], ['passwd', 'usermod'])

    def test_a_block_is_shown_only_while_its_rule_is_in_force(self):
        server = self.server()
        server.save('alice', ssh=False)
        self.assertFalse(server.user('alice')['ssh'])
        (server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf').unlink()
        self.assertTrue(server.user('alice')['ssh'])
        server.save('alice', ssh=False)
        self.assertTrue((server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf').exists())
        self.assertFalse(server.user('alice')['ssh'])

    def test_a_file_that_already_stood_at_the_rule_path_is_kept(self):
        server = Server(tempfile.mkdtemp(dir=self.folder.name), include=True)
        dropin = server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf'
        dropin.write_text('PasswordAuthentication no\n')
        server.config_ok = False
        self.assertRaises(REMOTE.Error, lambda: server.save('alice', ssh=False))
        self.assertEqual(dropin.read_text(), 'PasswordAuthentication no\n')

    def test_an_account_that_cannot_be_removed_again_is_locked_and_reported(self):
        server = self.server()
        server.refuse.update({'chpasswd', 'userdel'})
        error = self.refused('uncertain', lambda: server.save('bob', password='secret', groups=['sudo']))
        self.assertNotIn('removed again', str(error))
        self.assertEqual(error.detail, 'bob')
        self.assertIsNotNone(server.user('bob'))
        self.assertEqual(server.calls[-2:], [['passwd', '-l', 'bob'], ['usermod', '-G', '', '--', 'bob']])
        self.assertEqual(server.user('bob')['groups'], [])

    def test_refused_ssh_rule_is_removed_and_nothing_else_changes(self):
        for include in (True, False):
            with self.subTest(include=include):
                server = Server(tempfile.mkdtemp(dir=self.folder.name), include=include)
                original, server.config_ok = server.text('etc/ssh/sshd_config'), False
                error = self.refused('unsupported', lambda: server.save('alice', ssh=False))
                self.assertIn('nothing was changed', str(error))
                self.assertEqual(server.text('etc/ssh/sshd_config'), original)
                self.assertFalse((server.root / 'etc/ssh/sshd_config.d/00-nito-users.conf').exists())
                self.assertTrue(server.user('alice')['ssh'])
                self.assertNotIn('usermod', [call[0] for call in server.calls])

    def test_login_account_and_root_are_protected(self):
        server = self.server()
        before = server.text('etc/passwd') + server.text('etc/group') + server.text('etc/shadow')
        for change in ({'groups': []}, {'ssh': False}, {'locked': True}, {'shell': '/bin/sh'}):
            self.refused('blocked', lambda: server.save('admin1', **change))
        self.refused('blocked', lambda: server.apply(kind='delete_user', name='admin1', remove_home=False))
        self.refused('blocked', lambda: server.apply(kind='delete_user', name='root', remove_home=False))
        self.refused('blocked', lambda: server.apply(kind='delete_user', name='daemon', remove_home=False))
        self.refused('blocked', lambda: server.save('root', full_name='Other'))
        self.refused('blocked', lambda: server.save('root', password='secret'))
        self.assertEqual(server.calls, [])
        self.assertEqual(server.text('etc/passwd') + server.text('etc/group') + server.text('etc/shadow'), before)
        server.save('admin1', full_name='Admin', groups=['sudo', 'team'], password='new one')
        self.assertEqual(server.user('admin1')['groups'], ['sudo', 'team'])
        server.save('admin1', groups=['sudo'])
        self.assertEqual(server.user('admin1')['groups'], ['sudo'])

    def test_groups(self):
        server = self.server()
        state = server.apply(kind='create_group', name='crew')
        self.assertTrue(next(group for group in state['groups'] if group['name'] == 'crew')['removable'])
        server.apply(kind='delete_group', name='crew')
        self.assertEqual(server.calls, [['groupadd', '--', 'crew'], ['groupdel', '--', 'crew']])
        for name in ('team', 'sudo', 'alice', 'root'):
            self.refused('blocked', lambda: server.apply(kind='delete_group', name=name))
        self.refused('changed', lambda: server.apply(kind='delete_group', name='missing'))
        self.refused('changed', lambda: server.apply(kind='create_group', name='team'))
        self.refused('invalid', lambda: server.apply(kind='create_group', name='nito-nossh'))
        self.assertEqual(len(server.calls), 2)

    def test_delete_user(self):
        server = self.server()
        server.apply(kind='delete_user', name='alice', remove_home=False)
        self.assertEqual((server.calls, server.user('alice')), ([['userdel', '--', 'alice']], None))
        server.save('bob')
        server.apply(kind='delete_user', name='bob', remove_home=True)
        self.assertEqual(server.calls[-1], ['userdel', '-r', '--', 'bob'])
        self.refused('changed', lambda: server.apply(kind='delete_user', name='bob', remove_home=True))
        self.refused('changed', lambda: server.apply(kind='delete_user', name='admin1'))

    def test_invalid_requests_change_nothing(self):
        server = self.server()
        bad_key = 'ssh-ed25519 ' + base64.b64encode(struct.pack('>I', 7) + b'ssh-rsa' + bytes(40)).decode()
        for change in ({'full_name': 'a:b'}, {'full_name': 'a,b'}, {'full_name': 'x' * 121}, {'full_name': 'a\nb'}, {'shell': '/bin/zsh'},
                       {'shell': 'relative'}, {'groups': ['missing']}, {'groups': 'team'}, {'groups': ['nito-nossh']}, {'ssh': 'yes'},
                       {'locked': 1}, {'password': ''}, {'password': 'a\nb'}, {'password': 'x' * 257}, {'password': 5},
                       {'key': 'command="id" ' + key()}, {'key': key() + '\n' + key(2)}, {'key': bad_key}, {'key': 'ssh-ed25519 !!!!'}):
            with self.subTest(change=change):
                self.refused('invalid', lambda: server.save('bob', **change))
        self.refused('invalid', lambda: server.save('alice', key=key()))
        for name in ('Bob', '1bob', 'bob smith', '-bob', 'b' * 33, '', 'bob;id', 'nito-nossh', 5):
            with self.subTest(name=name):
                self.refused('invalid', lambda: server.apply(kind='save_user', name=name, new=True, full_name='', shell='/bin/sh', groups=[], ssh=True))
        self.refused('blocked', lambda: server.apply(kind='delete_user', name='nobody', remove_home=False))
        self.refused('invalid', lambda: server.apply(kind='rename_user', name='alice'))
        self.refused('changed', lambda: server.save('alice', new=True))
        self.refused('changed', lambda: server.save('bob', new=False))
        self.refused('changed', lambda: server.users.apply({'op': 'apply', 'snapshot': '0' * 64, 'action': {'kind': 'create_group', 'name': 'crew'}}))
        self.refused('changed', lambda: server.users.apply({'op': 'apply', 'snapshot': server.users.state()['snapshot'], 'action': 'x'}))
        self.assertEqual(server.calls, [])

    def test_key_is_not_written_through_links(self):
        server = self.server()
        original = server.run

        def planted(arguments, data=None, timeout=12):
            result = original(arguments, data, timeout)
            if os.path.basename(arguments[0]) == 'useradd':
                (server.root / 'home/bob/.ssh').symlink_to(server.root / 'etc')
            return result
        server.users.run = planted
        with owned_by_new_account():
            self.refused('refused', lambda: server.save('bob', key=key()))
        self.assertFalse((server.root / 'etc/authorized_keys').exists())
        self.assertIsNone(server.user('bob'))

    def test_main_requires_root_and_reports_state_after_refusal(self):
        def run(request, euid=1000, sudo=False):
            output = BytesIO()
            stdin = type('Input', (), {'buffer': BytesIO(json.dumps(request).encode())})()
            stdout = type('Output', (), {'buffer': output})()
            with patch.object(REMOTE.sys, 'stdin', stdin), patch.object(REMOTE.sys, 'stdout', stdout), \
                    patch.object(REMOTE.os, 'geteuid', return_value=euid), patch.object(REMOTE.resource, 'setrlimit'), \
                    patch.object(REMOTE.os.path, 'exists', return_value=sudo), patch.object(REMOTE, 'context', return_value={'uid': 1000, 'user': 'admin1'}):
                REMOTE.main()
            return json.loads(output.getvalue())
        reply = run({'op': 'inspect'})
        self.assertEqual((reply['ok'], reply['code']), (False, 'no_sudo'))
        self.assertIn('needs root', reply['error'])
        self.assertEqual(run({'op': 'rename'})['ok'], False)
        self.assertEqual(run([1])['error'], 'The server management request is invalid.')
        server = self.server()
        with patch.object(REMOTE, 'Users', return_value=server.users):
            self.assertEqual(run({'op': 'inspect', 'sudoPassword': 'x'}, euid=0, sudo=True)['user'], 'admin1')
            reply = run({'op': 'apply', 'snapshot': server.users.state()['snapshot'],
                         'action': {'kind': 'delete_user', 'name': 'admin1', 'remove_home': False}}, euid=0, sudo=True)
        self.assertEqual((reply['ok'], reply['code'], reply['state']['user']), (False, 'blocked', 'admin1'))
        server.users.daemon = {'pid': 7, 'config': '/opt/alt.conf'}
        with patch.object(REMOTE, 'Users', return_value=server.users):
            reply = run({'op': 'inspect'}, euid=0, sudo=True)
        self.assertEqual((reply['ok'], reply['code'], reply['detail'], 'state' in reply), (False, 'unsupported', '/opt/alt.conf', False))

    def test_elevation_matches_the_key_helper(self):
        calls = []

        def answer(replies):
            def run(arguments, data=None, timeout=12):
                calls.append((arguments, data))
                reply = replies.pop(0)
                marker = re.search(rb"NITO-ROOT-[0-9a-f]{32}\\n", arguments[-1].encode()).group(0).replace(b'\\n', b'\n')
                return (0, marker + reply, b'') if isinstance(reply, bytes) and reply.startswith(b'{') else (1, b'', reply)
            return run
        present = lambda wanted: (lambda path: path in wanted)
        with patch.object(REMOTE, 'trusted_program', side_effect=lambda path: path), patch.object(REMOTE, 'source_code', return_value='pass'):
            with patch.object(REMOTE.os.path, 'exists', side_effect=present({'/usr/bin/sudo'})):
                with patch.object(REMOTE, 'command', side_effect=answer([b'{"ok":true}'])):
                    self.assertEqual(REMOTE.elevate({'op': 'inspect'}, {'user': 'a'}), {'ok': True})
                self.assertEqual(calls[-1][0][:3], ['/usr/bin/sudo', '-n', '--'])
                with patch.object(REMOTE, 'command', side_effect=answer([b'sudo: a password is required'])):
                    self.assertEqual(self.refused('needs_sudo', lambda: REMOTE.elevate({'op': 'inspect'}, {'user': 'a'})).code, 'needs_sudo')
                with patch.object(REMOTE, 'command', side_effect=answer([b'sudo-rs: interactive authentication is required', b'{"ok":true}'])):
                    self.assertEqual(REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'secret'}, {'user': 'a'}), {'ok': True})
                self.assertEqual(calls[-1][0][:5], ['/usr/bin/sudo', '-S', '-k', '-p', ''])
                self.assertTrue(calls[-1][1].startswith(b'secret\n{'))
                self.assertNotIn(b'secret', calls[-1][1][7:])
                with patch.object(REMOTE, 'command', side_effect=answer([b'not in sudoers'])):
                    self.refused('no_sudo', lambda: REMOTE.elevate({'op': 'inspect'}, {'user': 'a'}))
                for words in (b'alice is not in the sudoers file.', b'alice is not allowed to run sudo on web.', b'Sorry, user alice may not run sudo on web.'):
                    with patch.object(REMOTE, 'command', side_effect=answer([b'sudo: a password is required', words])):
                        self.refused('no_sudo', lambda: REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'secret'}, {'user': 'a'}))
                for words in (b'Sorry, try again.\nsudo: 1 incorrect password attempt', b"Sorry, user alice is not allowed to execute '/usr/bin/python3' as root on web."):
                    with patch.object(REMOTE, 'command', side_effect=answer([b'sudo: a password is required', words])):
                        self.refused('denied', lambda: REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'secret'}, {'user': 'a'}))
                self.refused('denied', lambda: REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'a\nb'}, {'user': 'a'}))
            with patch.object(REMOTE.os.path, 'exists', side_effect=present({'/usr/bin/doas'})):
                with patch.object(REMOTE, 'command', side_effect=answer([b'doas: Authentication required'])):
                    self.assertIn('nopass', str(self.refused('denied', lambda: REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'x'}, {'user': 'a'}))))
                self.assertEqual(calls[-1][0][:3], ['/usr/bin/doas', '-n', '--'])
            with patch.object(REMOTE.os.path, 'exists', return_value=False):
                self.assertIn('needs root', str(self.refused('no_sudo', lambda: REMOTE.elevate({'op': 'inspect'}, {'user': 'a'}))))

    def test_source_rules(self):
        source = (ROOT / 'src/server_users_remote.py').read_text()
        self.assertLess(len(source.encode()), 81920)
        self.assertNotIn('shell=True', source)
        self.assertNotIn('os.system', source)
        self.assertIsNone(re.search(r"open\([^)]*etc/(passwd|group|shadow)[^)]*'[wa]", source))
        translations = ROOT / 'src/translations/nl.json'
        if not translations.exists():
            return
        catalogue = json.loads(translations.read_text(encoding='utf-8'))
        messages = set(re.findall(r"fail\(\s*'((?:[^'\\]|\\.)*)'", source))
        self.assertGreater(len(messages), 15)
        self.assertEqual(sorted(message for message in messages if message not in catalogue), [])

if __name__ == '__main__':
    unittest.main()
