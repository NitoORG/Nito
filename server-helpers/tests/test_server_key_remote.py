import ast
import base64
import importlib.util
import json
import os
import pathlib
import pwd
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from io import BytesIO
from unittest.mock import MagicMock
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('server_key_remote', ROOT / 'src/server_key_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)

def key(value, comment='fixture'):
    name = b'ssh-ed25519'
    raw = struct.pack('>I', len(name)) + name + struct.pack('>I', 32) + bytes([value]) * 32
    return 'ssh-ed25519 ' + base64.b64encode(raw).decode() + ' ' + comment

OLD, NEW = key(1), key(2)

class Fixture(REMOTE.Runtime):
    def __init__(self, root, guard=None):
        self.root = pathlib.Path(root)
        home = self.root / 'home'
        home.mkdir(mode=0o700)
        config = self.root / 'sshd_config'
        config.write_text('PubkeyAuthentication yes\nPasswordAuthentication yes\n')
        config.chmod(0o600)
        account = pwd.getpwuid(os.getuid())
        login = {'uid': os.getuid(), 'gid': os.getgid(), 'user': account.pw_name,
                 'home': str(home), 'connection': {'client': '127.0.0.1', 'client_port': 43210,
                 'server': '127.0.0.1', 'server_port': 2222},
                 'boot_id': pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
        self.options = {'authorizedkeysfile': '.ssh/authorized_keys .ssh/authorized_keys2',
                        'pubkeyauthentication': 'yes', 'passwordauthentication': 'yes',
                        'kbdinteractiveauthentication': 'yes', 'authenticationmethods': 'any',
                        'permitemptypasswords': 'no', 'pubkeyacceptedalgorithms': 'ssh-ed25519,rsa-sha2-512,rsa-sha2-256,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256', 'requiredrsasize': '1024', 'persourcepenalties': 'no'}
        self.reloads = []
        self.shadow, self.password_calls, self.password_failure = '$6$old', [], False
        self.reload_failure = False
        self.process_failure = False
        self.validate_failure = False
        daemon = {'process': {'pid': os.getpid(), 'executable': sys.executable,
                             'start': 'fixture', 'uid': os.getuid(), 'arguments': [sys.executable]},
                  'config': str(config), 'arguments': ['-f', str(config)]}
        super().__init__(login, daemon, str(self.root / 'state'), guard or self.ready)

    @staticmethod
    def ready(directory):
        pathlib.Path(directory, 'ready').write_text('ready')
        pathlib.Path(directory, 'ready').chmod(0o600)

    def server_version(self):
        return 'OpenSSH_9.9p2'

    def algorithm_supported(self, algorithm, option):
        return True

    def daemon_check(self):
        if self.process_failure:
            REMOTE.fail('The SSH server process changed.', 'changed')

    def sshd(self, testing=False, alternate=None):
        content = pathlib.Path(alternate or self.daemon['config']).read_text()
        if 'CORRUPT' in content or self.validate_failure:
            REMOTE.fail('The SSH configuration failed validation.')
        result = dict(self.options)
        appended = '\nMatch User ' + self.login['user'] + '\n'
        if appended + '    PasswordAuthentication yes\n' in content:
            result['passwordauthentication'] = 'yes'
        elif appended in content and 'OVERRIDE' not in content:
            result['passwordauthentication'] = 'no'
            result['kbdinteractiveauthentication'] = 'no'
        return {} if testing else result

    def reload(self):
        self.daemon_check()
        self.sshd(True)
        self.reloads.append(pathlib.Path(self.daemon['config']).read_text())
        if self.reload_failure:
            REMOTE.fail('Reload failed.')

    def shadow_hash(self):
        if self.shadow is None:
            REMOTE.fail('The password of this account is not kept on this server and cannot be set here.')
        return self.shadow

    def chpasswd(self):
        return 'chpasswd'

    def set_password(self, value, encrypted=False):
        self.password_calls.append((value, encrypted))
        if self.password_failure:
            REMOTE.fail('The server refused the new password: fixture')
        self.shadow = value if encrypted else '$6$new-' + value

    def remove_keys(self):
        self.options['permitrootlogin'] = 'yes'
        public, unused = self.inspect()
        return self.stage({'op': 'stage', 'snapshot': public['snapshot'], 'password_login': True})['transaction']

    def enable(self, token, password='new secret'):
        return self.transaction({'op': 'enable_password', 'transaction': token, 'password': password})

    @property
    def authorized(self):
        return pathlib.Path(self.home, '.ssh/authorized_keys')

    def install(self, content=OLD + '\n'):
        self.authorized.parent.mkdir(mode=0o700, exist_ok=True)
        self.authorized.write_text(content)
        self.authorized.chmod(0o600)

    def begin(self, desired=None, changes=None, selected=NEW):
        public, unused = self.inspect()
        if changes is None:
            changes = [{'path': str(self.authorized), 'content': desired if desired is not None else NEW + '\n'}]
        return self.stage({'op': 'stage', 'snapshot': public['snapshot'], 'changes': changes, 'test_key': selected})['transaction']

    def op(self, token, operation):
        return self.transaction({'op': operation, 'transaction': token})

    def state(self, token):
        path = pathlib.Path(self.state_root, token, 'state.json')
        return json.loads(path.read_text())

    def write_state(self, token, state):
        self.save_state(str(pathlib.Path(self.state_root, token)), state)

class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='nito-remote-test-')
        self.fixture = Fixture(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def error(self, call, code=None):
        with self.assertRaises(REMOTE.Error) as caught:
            call()
        if code:
            self.assertEqual(caught.exception.code, code)
        return str(caught.exception)

    def test_key_validation_and_comments(self):
        self.assertTrue(REMOTE.public_key(OLD))
        self.assertFalse(REMOTE.public_key('ssh-ed25519 invalid'))
        self.assertFalse(REMOTE.public_key('command="false" ' + OLD))
        self.assertEqual(REMOTE.authentication_blob(OLD + " comment's \"unclosed"), REMOTE.authentication_blob(OLD))
        self.assertEqual(REMOTE.authentication_blob('from="127.0.0.1",no-agent-forwarding ' + OLD), REMOTE.authentication_blob(OLD))
        self.assertIsNone(REMOTE.authentication_blob('cert-authority ' + OLD))
        self.assertIsNone(REMOTE.authentication_blob('from="bad ' + OLD))

    def test_configuration_equals_forms(self):
        for line in ['Include /tmp/include', 'Include=/tmp/include', 'Include = /tmp/include', 'Include= /tmp/include']:
            self.assertEqual(REMOTE.config_parts(line), ['Include', '/tmp/include'])
        self.assertEqual(REMOTE.config_parts('  # comment'), [])
        self.assertEqual(REMOTE.config_parts('AuthorizedKeysFile="/space directory/key"'), ['AuthorizedKeysFile', '/space directory/key'])

    def test_config_graph_equals_and_new_glob(self):
        path = pathlib.Path(self.fixture.daemon['config'])
        includes = pathlib.Path(self.temporary.name, 'includes')
        includes.mkdir(mode=0o700)
        first = includes / 'first.conf'
        first.write_text('PubkeyAuthentication yes\n')
        path.write_text('Include = ' + str(includes / '*.conf') + '\n')
        graph = REMOTE.config_graph(str(path), self.fixture.uid)
        self.assertIn(str(first), graph['files'])
        second = includes / 'second.conf'
        second.write_text('PasswordAuthentication yes\n')
        changed = REMOTE.config_graph(str(path), self.fixture.uid)
        self.assertNotEqual(REMOTE.graph_identity(graph), REMOTE.graph_identity(changed))

    def test_custom_main_relative_includes_keep_standard_ssh_directory(self):
        config = pathlib.Path(self.fixture.daemon['config'])
        config.write_text('Include sshd_config.d/*.conf\n')
        included = pathlib.Path(self.temporary.name, 'included.conf')
        included.write_text('PubkeyAuthentication yes\n')
        selected = '/etc/ssh/sshd_config.d/fixture.conf'
        read_file = REMOTE.read_file
        patterns = []
        def contents(path, *args):
            return read_file(str(included) if path == selected else path, *args)
        def matches(pattern):
            patterns.append(pattern)
            return [selected] if pattern == '/etc/ssh/sshd_config.d/*.conf' else []
        with patch.object(REMOTE, 'read_file', side_effect=contents), patch.object(REMOTE.glob, 'glob', side_effect=matches):
            graph = REMOTE.config_graph(str(config), self.fixture.uid)
        self.assertEqual(patterns, ['/etc/ssh/sshd_config.d/*.conf'])
        self.assertIn(selected, graph['files'])
        self.assertNotIn(str(config.parent / 'sshd_config.d/fixture.conf'), graph['files'])
        config.write_text('Include ../sshd_config\n')
        self.error(lambda: REMOTE.config_graph(str(config), self.fixture.uid))

    def test_paths_tokens_shared_patterns(self):
        f = self.fixture
        f.options['authorizedkeysfile'] = '.ssh/authorized_keys %h/.ssh/%u-%U-%%'
        public, unused = f.inspect()
        self.assertEqual(unused['files'][1]['path'], f.home + '/.ssh/' + f.login['user'] + '-' + str(f.uid) + '-%')
        for value in ['/etc/shared-keys', '/etc/%%u', '.ssh/*.pub', '%Z/key', '~/.ssh/key', '$HOME/key']:
            f.options['authorizedkeysfile'] = value
            self.error(f.inspect)

    def test_quoted_paths_refuse_config_and_cli(self):
        f = self.fixture
        config = pathlib.Path(f.daemon['config'])
        config.write_text('AuthorizedKeysFile "' + f.home + '/space directory/keys"\n')
        self.error(f.inspect)
        config.write_text('PubkeyAuthentication yes\n')
        f.daemon['arguments'].extend(['-o', 'AuthorizedKeysFile="' + f.home + '/space directory/keys"'])
        self.error(f.inspect)

    def test_shared_key_parent_must_already_exist(self):
        f = self.fixture
        directory = pathlib.Path(self.temporary.name, 'central-keys')
        f.options['authorizedkeysfile'] = str(directory / '%u')
        self.error(f.inspect, 'unsupported')
        self.assertFalse(directory.exists())

    def test_shared_key_file_creation_and_metadata(self):
        f = self.fixture
        directory = pathlib.Path(self.temporary.name, 'central-keys')
        directory.mkdir(mode=0o700)
        path = directory / f.login['user']
        f.options['authorizedkeysfile'] = str(directory / '%u')
        changes = [{'path': str(path), 'content': NEW + '\n'}]
        token = f.begin(changes=changes)
        info = path.stat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
        self.assertEqual((info.st_uid, info.st_gid), (os.geteuid(), os.getegid()))
        self.assertNotIn(str(directory), f.state(token)['created'])
        f.op(token, 'rollback')
        self.assertFalse(path.exists())
        self.assertTrue(directory.exists())
        path.write_text(OLD + '\n')
        path.chmod(0o600)
        original = path.read_bytes()
        token = f.begin(changes=changes)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        f.op(token, 'rollback')
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_inspection_public_metadata_and_external_sources(self):
        f = self.fixture
        f.install('# retained\n' + OLD + '\n')
        public, unused = f.inspect()
        self.assertTrue(public['ok'])
        self.assertEqual(public['files'][0]['content'], '# retained\n' + OLD + '\n')
        self.assertNotIn('attributes', public['files'][0])
        self.assertNotIn('stamp', public['files'][0])
        self.assertTrue(public['can_disable_password'])
        self.assertEqual(public['boot_id'], f.login['boot_id'])
        before = f.authorized.read_bytes()
        for name in ('authorizedkeyscommand', 'trustedusercakeys', 'authorizedprincipalscommand'):
            f.options[name] = '/usr/bin/provider'
            self.error(f.inspect, 'unsupported')
            self.assertEqual(f.authorized.read_bytes(), before)
            f.options[name] = 'none'

    def test_missing_ssh_directory_and_file(self):
        f = self.fixture
        token = f.begin()
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        self.assertEqual(stat.S_IMODE(f.authorized.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(f.authorized.stat().st_mode), 0o600)
        f.op(token, 'rollback')
        self.assertFalse(f.authorized.exists())
        self.assertFalse(f.authorized.parent.exists())

    def test_stage_additive_commit_and_rollback_exact_bytes(self):
        f = self.fixture
        original = '# keep\r\nfrom="127.0.0.1",no-agent-forwarding ' + OLD + '\r\n'
        f.install(original)
        token = f.begin()
        self.assertEqual(f.authorized.read_bytes(), original.encode() + (NEW + '\n').encode())
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        f.op(token, 'rollback')
        self.assertEqual(f.authorized.read_bytes(), original.encode())
        before = f.authorized.stat().st_ino
        f.op(token, 'rollback')
        self.assertEqual(f.authorized.stat().st_ino, before)

    def test_without_login_test_only_adds(self):
        f = self.fixture
        original = '# keep\n' + OLD + '\n'
        f.install(original)
        public, unused = f.inspect()
        request = {'op': 'stage', 'snapshot': public['snapshot'], 'test_key': NEW, 'add_only': True,
                   'changes': [{'path': str(f.authorized), 'content': NEW + '\n'}]}
        token = f.stage(dict(request))['transaction']
        staged = original + NEW + '\n'
        self.assertEqual(f.authorized.read_text(), staged)
        self.assertTrue(f.state(token)['add_only'])
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), staged)
        message = self.error(lambda: f.op(token, 'disable_password'))
        self.assertIn('Without the login test password login cannot be disabled.', message)
        self.assertEqual(f.authorized.read_text(), original)
        self.assertEqual(len(f.reloads), 0)
        public, unused = f.inspect()
        request['snapshot'] = public['snapshot']
        token = f.stage(dict(request))['transaction']
        f.op(token, 'commit')
        f.op(token, 'confirm')
        self.assertEqual(f.authorized.read_text(), staged)
        self.assertEqual(f.state(token)['phase'], 'confirmed')
        public, unused = f.inspect()
        request = {'op': 'stage', 'snapshot': public['snapshot'], 'test_key': NEW, 'add_only': True,
                   'changes': [{'path': str(f.authorized), 'delete': True, 'remove_lines': []}]}
        self.error(lambda: f.stage(dict(request)))
        self.assertEqual(f.authorized.read_text(), staged)
        token = f.begin()
        self.assertFalse(f.state(token)['add_only'])
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        f.op(token, 'rollback')

    def test_untested_run_keeps_password_login(self):
        f = self.fixture
        original = '# keep\n' + OLD + '\n'
        f.install(original)
        public, unused = f.inspect()
        request = {'op': 'stage', 'snapshot': public['snapshot'], 'test_key': NEW, 'untested': True,
                   'changes': [{'path': str(f.authorized), 'content': NEW + '\n'}]}
        token = f.stage(dict(request))['transaction']
        self.assertEqual(f.authorized.read_text(), original + NEW + '\n')
        self.assertTrue(f.state(token)['untested'])
        self.assertFalse(f.state(token)['add_only'])
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        message = self.error(lambda: f.op(token, 'disable_password'))
        self.assertIn('Without the login test password login cannot be disabled.', message)
        self.assertEqual(f.authorized.read_text(), original)
        self.assertEqual(len(f.reloads), 0)
        public, unused = f.inspect()
        request['snapshot'] = public['snapshot']
        token = f.stage(dict(request))['transaction']
        f.op(token, 'commit')
        f.op(token, 'confirm')
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        self.assertEqual(f.state(token)['phase'], 'confirmed')
        f.install(original)
        public, unused = f.inspect()
        request.update({'snapshot': public['snapshot'], 'untested': 'yes'})
        token = f.stage(dict(request))['transaction']
        self.assertFalse(f.state(token)['untested'])
        f.op(token, 'rollback')
        public, unused = f.inspect()
        request = {'op': 'stage', 'snapshot': public['snapshot'], 'test_key': NEW, 'add_only': True,
                   'changes': [{'path': str(f.authorized), 'content': NEW + '\n'}]}
        token = f.stage(dict(request))['transaction']
        self.assertTrue(f.state(token)['untested'])
        f.op(token, 'rollback')

    def test_no_changes_transaction(self):
        f = self.fixture
        f.install()
        token = f.begin(changes=[], selected=OLD)
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        f.op(token, 'commit')
        f.op(token, 'confirm')
        self.assertEqual(f.state(token)['phase'], 'confirmed')
        self.error(lambda: f.op(token, 'rollback'), 'changed')

    def test_selected_test_key_must_remain_normal_entry(self):
        f = self.fixture
        f.install()
        for content in ['', '# comment\n', 'cert-authority ' + NEW + '\n']:
            self.error(lambda: f.begin(desired=content))
        self.error(lambda: f.begin(desired=NEW + '\n', selected=OLD))
        self.assertEqual(f.authorized.read_text(), OLD + '\n')

    def test_unchanged_options_preserved_and_new_options_refused(self):
        f = self.fixture
        original = 'from="127.0.0.1" ' + OLD + '\n'
        f.install(original)
        self.error(lambda: f.begin(desired='command="false" ' + NEW + '\n'))
        token = f.begin(desired=original, selected=OLD)
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), original)

    def test_snapshot_change_stops_stage(self):
        f = self.fixture
        f.install()
        public, unused = f.inspect()
        f.authorized.write_text(OLD + '\n# external\n')
        self.error(lambda: f.stage({'snapshot': public['snapshot'], 'changes': [], 'test_key': OLD}), 'changed')
        self.assertIn('# external', f.authorized.read_text())

    def test_competing_same_account_transaction_stops(self):
        f = self.fixture
        f.install()
        token = f.begin()
        self.error(f.inspect, 'changed')
        f.op(token, 'rollback')
        self.assertTrue(f.inspect()[0]['ok'])

    def test_concurrent_key_change_not_overwritten(self):
        f = self.fixture
        f.install()
        token = f.begin()
        external = OLD + '\n# administrator\n'
        f.authorized.write_text(external)
        self.error(lambda: f.op(token, 'commit'), 'changed')
        self.assertEqual(f.authorized.read_text(), external)
        state = f.state(token)
        self.assertEqual(state['phase'], 'rollback_conflict')
        self.assertEqual(state['files'][str(f.authorized)]['before']['content'], OLD + '\n')

    def test_new_include_change_prevents_commit(self):
        f = self.fixture
        includes = pathlib.Path(self.temporary.name, 'config.d')
        includes.mkdir(mode=0o700)
        pathlib.Path(f.daemon['config']).write_text('Include ' + str(includes / '*.conf') + '\n')
        f.install()
        token = f.begin()
        (includes / 'override.conf').write_text('PasswordAuthentication yes\n')
        self.error(lambda: f.op(token, 'commit'), 'changed')
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        self.assertEqual(f.reloads, [])

    def test_new_destination_is_not_replaced_on_race(self):
        f = self.fixture
        desired = NEW + '\n'
        public, unused = f.inspect()
        original_link = os.link
        inserted = False
        def competing_link(source, destination, **arguments):
            nonlocal inserted
            if not inserted and destination == 'authorized_keys':
                inserted = True
                f.authorized.write_text('# administrator-created\n')
                f.authorized.chmod(0o600)
            return original_link(source, destination, **arguments)
        with patch.object(REMOTE.os, 'link', competing_link):
            self.error(lambda: f.stage({'snapshot': public['snapshot'], 'changes': [{'path': str(f.authorized), 'content': desired}], 'test_key': NEW}), 'changed')
        self.assertEqual(f.authorized.read_text(), '# administrator-created\n')

    def test_interrupted_publication_is_recovered(self):
        f = self.fixture
        f.install()
        original = os.replace
        crashed = False
        def interrupted(source, destination, **arguments):
            nonlocal crashed
            original(source, destination, **arguments)
            if not crashed and destination == 'authorized_keys':
                crashed = True
                raise OSError('interrupted publication')
        with patch.object(REMOTE.os, 'replace', interrupted):
            with self.assertRaises(OSError):
                f.begin()
        self.assertEqual(f.authorized.read_text(), OLD + '\n')

    def test_password_change_only_after_commit(self):
        f = self.fixture
        f.install()
        token = f.begin()
        self.error(lambda: f.op(token, 'disable_password'), 'changed')
        self.assertEqual(f.reloads, [])
        self.assertEqual(f.state(token)['phase'], 'rolled_back')

    def test_password_prefix_and_effective_policy(self):
        f = self.fixture
        config = pathlib.Path(f.daemon['config'])
        original = config.read_text() + '\n\n'
        config.write_text(original)
        f.install()
        token = f.begin()
        f.op(token, 'commit')
        f.op(token, 'disable_password')
        self.assertTrue(config.read_text().startswith(original))
        self.assertEqual(len(f.reloads), 1)
        self.assertIn('Match User ' + f.login['user'], config.read_text())
        f.op(token, 'rollback')
        self.assertEqual(config.read_text(), original)
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        self.assertEqual(len(f.reloads), 2)

    def test_password_precedence_or_mfa_not_weakened(self):
        f = self.fixture
        config = pathlib.Path(f.daemon['config'])
        config.write_text(config.read_text() + '# OVERRIDE\n')
        self.assertFalse(f.inspect()[0]['can_disable_password'])
        config.write_text('PubkeyAuthentication yes\n')
        f.options['authenticationmethods'] = 'publickey,password publickey,keyboard-interactive'
        self.assertFalse(f.inspect()[0]['can_disable_password'])

    def test_corrupted_candidate_is_not_reloaded(self):
        f = self.fixture
        f.install()
        original = pathlib.Path(f.daemon['config']).read_bytes()
        with patch.object(f, 'password_content', return_value='CORRUPT\n'):
            self.assertFalse(f.inspect()[0]['can_disable_password'])
            token = f.begin()
            f.op(token, 'commit')
            self.error(lambda: f.op(token, 'disable_password'))
        self.assertEqual(f.reloads, [])
        self.assertEqual(pathlib.Path(f.daemon['config']).read_bytes(), original)
        self.assertEqual(f.authorized.read_text(), OLD + '\n')

    def test_changed_config_during_rollback_keeps_tested_key(self):
        f = self.fixture
        f.install()
        token = f.begin()
        f.op(token, 'commit')
        f.op(token, 'disable_password')
        config = pathlib.Path(f.daemon['config'])
        external = config.read_text() + '# administrator\n'
        config.write_text(external)
        self.error(lambda: f.op(token, 'rollback'), 'changed')
        self.assertEqual(config.read_text(), external)
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        self.assertTrue(f.state(token)['keys_retained_for_access'])
        self.assertEqual(f.state(token)['phase'], 'rollback_conflict')

    def test_empty_password_policy_refused(self):
        self.fixture.options['permitemptypasswords'] = 'yes'
        self.error(self.fixture.inspect)

    def test_reload_failure_keeps_new_access_key(self):
        f = self.fixture
        f.install()
        token = f.begin()
        f.op(token, 'commit')
        f.reload_failure = True
        self.error(lambda: f.op(token, 'disable_password'))
        state = f.state(token)
        self.assertEqual(state['phase'], 'rollback_conflict')
        self.assertTrue(state.get('keys_retained_for_access'))
        self.assertEqual(f.authorized.read_text(), NEW + '\n')
        self.assertNotIn('Match User', pathlib.Path(f.daemon['config']).read_text())

    def test_lease_renew_expiry_and_invalid_token(self):
        f = self.fixture
        f.install()
        token = f.begin()
        old = f.state(token)['deadline']
        f.op(token, 'renew')
        self.assertGreaterEqual(f.state(token)['deadline'], old)
        state = f.state(token)
        state['deadline'] = time.monotonic() - 1
        f.write_state(token, state)
        self.error(lambda: f.op(token, 'renew'), 'expired')
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        self.error(lambda: f.op('../bad', 'rollback'), 'changed')

    def test_symlink_hardlink_and_writable_file_refused(self):
        f = self.fixture
        target = pathlib.Path(self.temporary.name, 'target')
        target.write_text(OLD + '\n')
        f.authorized.parent.mkdir(mode=0o700)
        f.authorized.symlink_to(target)
        self.assertIn('shared or clustered', self.error(f.inspect, 'unsupported'))
        self.assertEqual(target.read_text(), OLD + '\n')
        f.authorized.unlink()
        os.link(target, f.authorized)
        self.error(f.inspect)
        f.authorized.unlink()
        f.install()
        f.authorized.chmod(0o666)
        self.error(f.inspect)

    def test_private_material_and_oversized_content_refused(self):
        f = self.fixture
        f.install('-----BEGIN OPENSSH PRIVATE KEY-----\n')
        self.error(f.inspect)
        f.authorized.write_text('x' * (REMOTE.MAX_FILE + 1))
        self.error(f.inspect)

    def test_listener_title_without_its_counter(self):
        base = 'sshd: /usr/sbin/sshd -D -f /etc/ssh/sshd_config [listener]'
        seen = {tuple(REMOTE.steady_title([base + tail])) for tail in ('', ' 0 of 10-100 startups', ' 1 of 10-100 startups', ' 37 of 10-100 startups')}
        self.assertEqual(seen, {(base,)})
        self.assertEqual(REMOTE.daemon_arguments({'arguments': REMOTE.steady_title([base + ' 3 of 10-100 startups'])}),
                         REMOTE.daemon_arguments({'arguments': [base + ' 0 of 10-100 startups']}))
        plain = ['/usr/sbin/sshd', '-D', '-f', '/etc/ssh/sshd_config']
        self.assertEqual(REMOTE.steady_title(list(plain)), plain)
        self.assertEqual(REMOTE.steady_title(['sshd: root@pts/0']), ['sshd: root@pts/0'])
        source = pathlib.Path(REMOTE.__file__).read_text()
        self.assertIn("info['arguments'] = steady_title(info['arguments'])", source)

    def test_flattened_daemon_arguments(self):
        info = {'arguments': ['sshd: /usr/sbin/sshd -D -f /custom/sshd_config [listener] 0 of 10-100 startups']}
        config, arguments = REMOTE.daemon_arguments(info)
        self.assertEqual(config, '/custom/sshd_config')
        self.assertEqual(arguments, ['-f', '/custom/sshd_config'])
        self.error(lambda: REMOTE.daemon_arguments({'arguments': ['sshd: /usr/sbin/sshd -D -o PasswordAuthentication=yes [listener]']}))
        self.error(lambda: REMOTE.daemon_arguments({'arguments': ['/usr/sbin/sshd', '-o', 'Include=/unsafe']}))

    def test_flattened_crypto_policy_options_preserve_exact_algorithms(self):
        policy = ['Ciphers=aes256-gcm@openssh.com,aes128-ctr', 'MACs=hmac-sha2-512-etm@openssh.com',
                  'KexAlgorithms=curve25519-sha256,diffie-hellman-group14-sha256',
                  'PubkeyAcceptedKeyTypes=rsa-sha2-512,rsa-sha2-256',
                  'GSSAPIKexAlgorithms=gss-group14-sha256-']
        for prefix in ('-o', '-o '):
            with self.subTest(prefix=prefix):
                title = 'sshd: /usr/sbin/sshd -D ' + ' '.join(prefix + value for value in policy) + ' [listener] 0 of 10-100 startups'
                config, arguments = REMOTE.daemon_arguments({'arguments': [title]})
                expected = [part for value in policy for part in ('-o', value)] + ['-f', '/etc/ssh/sshd_config']
                self.assertEqual(config, '/etc/ssh/sshd_config')
                self.assertEqual(arguments, expected)
        for override in ('-o PasswordAuthentication=no', '-o AuthorizedKeysCommand=/bin/tool',
                         '-o Include=/etc/ssh/example', '-o Ciphers=aes256-ctr,',
                         '-o Ciphers=aes256-ctr hmac-sha2-512', '-o "Ciphers=aes256-ctr hmac-sha2-512"',
                         '-o Ciphers=', '-o Ciphers=aes256-ctr;false', '-oCiphers=aes256-ctr -oUnknown=yes'):
            with self.subTest(override=override):
                self.error(lambda: REMOTE.daemon_arguments({'arguments': ['sshd: /usr/sbin/sshd -D ' + override + ' [listener]']}))

    def test_distribution_configuration_fixtures(self):
        matrix = (
            ('RHEL', '/usr/sbin/sshd', 'OpenSSH_8.0p1', True, 'PubkeyAcceptedKeyTypes=rsa-sha2-512,ssh-ed25519'),
            ('SUSE', '/usr/sbin/sshd', 'OpenSSH_8.4p1', True, ''),
            ('Debian', '/usr/sbin/sshd', 'OpenSSH_9.2p1', False, ''),
            ('Ubuntu', '/usr/sbin/sshd', 'OpenSSH_9.6p1', False, ''),
            ('Raspberry Pi OS', '/usr/sbin/sshd', 'OpenSSH_9.2p1', False, ''),
            ('Fedora', '/usr/sbin/sshd', 'OpenSSH_10.0p2', False, 'Ciphers=aes256-gcm@openssh.com,aes128-ctr'),
            ('Arch Linux', '/usr/bin/sshd', 'OpenSSH_10.0p2', False, ''),
            ('AlmaLinux', '/usr/sbin/sshd', 'OpenSSH_8.0p1', True, 'MACs=hmac-sha2-512-etm@openssh.com'),
        )
        for name, executable, version, legacy, policy in matrix:
            with self.subTest(distribution=name), tempfile.TemporaryDirectory(prefix='nito-distro-fixture-') as directory:
                fixture = Fixture(directory)
                options = executable + ' -D -f ' + fixture.daemon['config']
                if policy:
                    options += ' -o' + policy
                config, arguments = REMOTE.daemon_arguments({'arguments': ['sshd: ' + options + ' [listener] 0 of 10-100 startups']})
                self.assertEqual(config, fixture.daemon['config'])
                fixture.daemon['arguments'] = arguments
                if legacy:
                    fixture.options['pubkeyacceptedkeytypes'] = fixture.options.pop('pubkeyacceptedalgorithms')
                fixture.install()
                with patch.object(fixture, 'server_version', return_value=version):
                    public, unused = fixture.inspect([NEW])
                    self.assertEqual(public['server_software'], version)
                    self.assertEqual({report['status'] for report in public['key_support'].values()}, {'allowed'})
                    self.assertTrue(public['can_disable_password'])
                    token = fixture.begin(OLD + '\n' + NEW + '\n')
                    fixture.op(token, 'commit')
                    fixture.op(token, 'disable_password')
                    self.assertIn(NEW, fixture.authorized.read_text())
                    self.assertEqual(stat.S_IMODE(fixture.authorized.stat().st_mode), 0o600)
                    fixture.op(token, 'rollback')
                    self.assertEqual(fixture.authorized.read_text(), OLD + '\n')
                    self.assertNotIn('Match User', pathlib.Path(config).read_text())

    def test_remove_keys_enables_password_then_removes_every_key(self):
        f = self.fixture
        f.options['passwordauthentication'] = 'no'
        f.install('# kept\n' + OLD + '\ncommand="true" ' + NEW + '\n')
        config = pathlib.Path(f.daemon['config'])
        early = f.remove_keys()
        self.error(lambda: f.op(early, 'commit'), 'changed')
        self.assertEqual(f.state(early)['phase'], 'rolled_back')
        token = f.remove_keys()
        self.assertIn(OLD, f.authorized.read_text())
        f.enable(token)
        self.assertIn('Match User ' + f.login['user'] + '\n    PasswordAuthentication yes\n', config.read_text())
        self.assertEqual((f.shadow, len(f.reloads)), ('$6$new-new secret', 1))
        self.assertIn(OLD, f.authorized.read_text())
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), '# kept\n')
        self.assertEqual(f.op(token, 'confirm')['phase'], 'confirmed')
        self.assertEqual(f.shadow, '$6$new-new secret')

    def test_remove_keys_rollback_restores_password_configuration_and_keys(self):
        f = self.fixture
        f.options['passwordauthentication'] = 'no'
        f.install(OLD + '\n' + NEW + '\n')
        config = pathlib.Path(f.daemon['config'])
        before = config.read_text()
        token = f.remove_keys()
        f.enable(token)
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), '')
        f.op(token, 'rollback')
        self.assertEqual(f.authorized.read_text(), OLD + '\n' + NEW + '\n')
        self.assertEqual(config.read_text(), before)
        self.assertEqual((f.shadow, f.password_calls[-1]), ('$6$old', ('$6$old', True)))
        self.assertEqual(f.state(token)['phase'], 'rolled_back')

    def test_remove_keys_rollback_keeps_a_password_changed_since(self):
        f = self.fixture
        f.options['passwordauthentication'] = 'no'
        f.install()
        token = f.remove_keys()
        f.enable(token)
        f.shadow = '$6$rotated-by-administrator'
        self.assertIn('concurrent changes', self.error(lambda: f.op(token, 'rollback'), 'changed'))
        self.assertEqual(f.shadow, '$6$rotated-by-administrator')
        state = f.state(token)
        self.assertEqual((state['phase'], state['conflicts']), ('rollback_conflict', ['/etc/shadow']))
        self.assertEqual(f.authorized.read_text(), OLD + '\n')

    def test_remove_keys_rollback_without_proof_keeps_a_changed_password(self):
        f = self.fixture
        f.options['passwordauthentication'] = 'no'
        f.install()
        token = f.remove_keys()
        f.enable(token)
        state = f.state(token)
        state.pop('password_new', None)
        f.write_state(token, state)
        f.shadow = '$6$set-by-administrator'
        self.assertIn('concurrent changes', self.error(lambda: f.op(token, 'rollback'), 'changed'))
        self.assertEqual(f.shadow, '$6$set-by-administrator')
        self.assertEqual(f.state(token)['conflicts'], ['/etc/shadow'])

    def test_remove_keys_failed_password_change_rolls_back(self):
        f = self.fixture
        f.options['passwordauthentication'] = 'no'
        f.install()
        config = pathlib.Path(f.daemon['config'])
        before = config.read_text()
        token = f.remove_keys()
        f.password_failure = True
        self.error(lambda: f.enable(token))
        self.assertEqual((config.read_text(), f.authorized.read_text()), (before, OLD + '\n'))
        self.assertEqual(f.state(token)['phase'], 'rolled_back')

    def test_remove_keys_with_password_login_already_on_changes_no_configuration(self):
        f = self.fixture
        f.install()
        config = pathlib.Path(f.daemon['config'])
        before = config.read_text()
        for invalid in ('', 'a\nb', 'x' * 1025, 7):
            token = f.remove_keys()
            self.error(lambda: f.enable(token, invalid))
            self.assertEqual(f.state(token)['phase'], 'rolled_back')
        token = f.remove_keys()
        f.enable(token)
        self.assertEqual((config.read_text(), f.reloads), (before, []))
        f.op(token, 'commit')
        self.assertEqual(f.authorized.read_text(), '')

    def test_remove_keys_refused_before_anything_changes(self):
        f = self.fixture
        f.install()
        f.options['permitrootlogin'] = 'yes'
        self.assertTrue(f.inspect()[0]['can_remove_keys'])
        f.shadow = None
        public = f.inspect()[0]
        self.assertFalse(public['can_remove_keys'])
        self.assertIn('not kept on this server', public['remove_keys_reason'])
        self.assertIn('not kept on this server', self.error(lambda: f.stage({'op': 'stage', 'snapshot': public['snapshot'], 'password_login': True})))
        self.assertEqual((f.authorized.read_text(), [n for n in os.listdir(f.state_root) if not n.startswith('.')] if os.path.isdir(f.state_root) else []), (OLD + '\n', []))
        f.shadow = '$6$old'
        f.options['passwordauthentication'] = 'no'
        f.options['authenticationmethods'] = 'publickey'
        self.assertFalse(f.inspect()[0]['can_remove_keys'])
        f.options['authenticationmethods'] = 'any'
        f.reload_problem = lambda: 'The SSH server cannot be reloaded with the current permissions.'
        public = f.inspect()[0]
        self.assertEqual((public['can_remove_keys'], public['remove_keys_reason']), (False, 'The SSH server cannot be reloaded with the current permissions.'))
        f.options['passwordauthentication'] = 'yes'
        self.assertTrue(f.inspect()[0]['can_remove_keys'])

    def test_password_login_can_be_disabled_again_after_remove_keys(self):
        f = self.fixture
        f.options['passwordauthentication'] = 'no'
        f.install()
        config = pathlib.Path(f.daemon['config'])
        before = config.read_text()
        token = f.remove_keys()
        f.enable(token)
        f.op(token, 'commit')
        f.op(token, 'confirm')
        self.assertTrue(config.read_text().endswith('Match User ' + f.login['user'] + '\n    PasswordAuthentication yes\n'))
        self.assertTrue(f.inspect()[0]['can_disable_password'])
        token = f.begin(NEW + '\n')
        f.op(token, 'commit')
        f.op(token, 'disable_password')
        self.assertEqual(config.read_text(), f.password_content(before))
        self.assertNotIn('Match User ' + f.login['user'] + '\n    PasswordAuthentication yes', config.read_text())
        f.op(token, 'confirm')
        self.assertTrue(f.inspect()[0]['password_disabled'])

    def test_nito_block_is_found_before_trailing_comments(self):
        f = self.fixture
        f.install()
        user = f.login['user']
        enabled = 'Port 22\n\nMatch User ' + user + '\n    PasswordAuthentication yes\n# added later\n\n'
        self.assertEqual(f.password_content(enabled), 'Port 22\n# added later\n\n\nMatch User ' + user + '\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n')
        other = 'Port 22\n\nMatch User ' + user + '\n    PasswordAuthentication yes\n    X11Forwarding no\n'
        self.assertTrue(f.password_content(other).startswith(other))
        disabled = f.password_content('Port 22\n') + '# note\n'
        self.assertEqual(f.without(disabled, 'no\n    KbdInteractiveAuthentication no\n'), 'Port 22\n# note\n')
        f.options['passwordauthentication'] = 'no'
        config = pathlib.Path(f.daemon['config'])
        token = f.remove_keys()
        f.enable(token)
        f.op(token, 'commit')
        f.op(token, 'confirm')
        config.write_text(config.read_text() + '# a comment of the administrator\n')
        self.assertTrue(f.inspect()[0]['can_disable_password'])

    @unittest.skipUnless(os.getuid() == 0, 'root account fixture')
    def test_remove_keys_needs_permit_root_login_for_root(self):
        f = self.fixture
        f.install()
        token = f.remove_keys()
        f.options['permitrootlogin'] = 'prohibit-password'
        self.assertIn('PermitRootLogin', self.error(lambda: f.enable(token)))
        self.assertEqual(f.shadow, '$6$old')

    def test_remove_keys_reopens_password_login_nito_disabled(self):
        f = self.fixture
        f.install()
        config = pathlib.Path(f.daemon['config'])
        before = config.read_text()
        config.write_text(f.password_content(before))
        token = f.remove_keys()
        f.enable(token)
        self.assertEqual(config.read_text(), before)

    def test_remote_source_stays_inside_protocol_limit(self):
        self.assertLessEqual(len((ROOT / 'src/server_key_remote.py').read_bytes()) + 8192, 96 * 1024)

    def test_selinux_new_directory_labeling(self):
        f = self.fixture
        calls = []
        with patch.object(REMOTE, 'label_created', lambda fd, path: calls.append(path)):
            token = f.begin()
        self.assertIn(str(f.authorized.parent), calls)
        f.op(token, 'rollback')

    def test_selinux_permissive_and_enforcing_label_new_files(self):
        for mode in ('0', '1'):
            with self.subTest(mode=mode), patch.object(pathlib.Path, 'read_text', return_value=mode):
                self.assertTrue(REMOTE.selinux_enabled())
                with patch.object(REMOTE.shutil, 'which', return_value='/usr/sbin/matchpathcon'), \
                     patch.object(REMOTE, 'command', return_value=(0, b'system_u:object_r:ssh_home_t:s0\n', b'')) as run, \
                     patch.object(REMOTE.os, 'setxattr') as label:
                    REMOTE.label_created(17, '/home/user/.ssh/authorized_keys')
                run.assert_called_once_with(['/usr/sbin/matchpathcon', '-n', '/home/user/.ssh/authorized_keys'])
                label.assert_called_once_with(17, 'security.selinux', b'system_u:object_r:ssh_home_t:s0\0')
        with patch.object(pathlib.Path, 'read_text', side_effect=FileNotFoundError):
            self.assertFalse(REMOTE.selinux_enabled())
        for mode in ('', 'unknown', '2'):
            with patch.object(pathlib.Path, 'read_text', return_value=mode):
                self.error(REMOTE.selinux_enabled)
        with patch.object(pathlib.Path, 'read_text', side_effect=PermissionError):
            self.error(REMOTE.selinux_enabled)
        f = self.fixture
        calls = []
        with patch.object(REMOTE, 'label_created', lambda fd, path: calls.append(path)):
            token = f.begin()
        self.assertIn(str(f.authorized.parent), calls)
        self.assertIn(str(f.authorized), calls)
        f.op(token, 'rollback')

    def test_watchdog_requires_readiness_before_publication(self):
        f = self.fixture
        f.install()
        f.guard_launcher = lambda directory: REMOTE.fail('watchdog failed')
        self.error(f.begin)
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        self.assertFalse(any(re_full_name.name != '.publication.lock' for re_full_name in pathlib.Path(f.state_root).iterdir()))

    def test_global_publication_lock_serializes_operators(self):
        f = self.fixture
        first = f.publication_lock()
        try:
            self.error(lambda: f.publication_lock(0), 'changed')
        finally:
            os.close(first)
        second = f.publication_lock(0)
        os.close(second)

    def test_immutable_target_refused_before_stage(self):
        f = self.fixture
        f.install()
        with patch.object(REMOTE.fcntl, 'ioctl', return_value=struct.pack('Q', 0x10)):
            self.error(f.inspect)
        self.assertEqual(f.authorized.read_text(), OLD + '\n')

    def test_privileged_marker_and_password_stdin(self):
        calls = []
        def invoke(arguments, data, timeout):
            calls.append((arguments, data))
            if '-n' in arguments:
                return 1, b'', b'sudo: a password is required'
            wrapper = arguments[-1]
            match = re.search(r'buffer.write\((b[^;]+?)\);', wrapper)
            marker = ast.literal_eval(match.group(1))
            return 0, marker + b'{"ok":true}', b''
        original_exists = os.path.exists
        request = {'op': 'inspect', 'sudoPassword': 'Private fixture password'}
        with patch.object(REMOTE, 'trusted_program', side_effect=lambda path: path), patch.object(REMOTE.os.path, 'exists', side_effect=lambda path: path == '/usr/bin/sudo' or original_exists(path)), patch.object(REMOTE, 'source_code', return_value='pass'), patch.object(REMOTE, 'command', side_effect=invoke):
            self.assertTrue(REMOTE.elevate(request, self.fixture.login)['ok'])
        self.assertEqual(len(calls), 2)
        for arguments, data in calls:
            self.assertEqual(arguments[0], '/usr/bin/sudo')
            self.assertIn('-I', arguments)
            self.assertNotIn('Private fixture password', repr(arguments))
        self.assertTrue(calls[1][1].startswith(b'Private fixture password\n'))
        self.assertNotIn('sudoPassword', request)

    def test_sudo_rs_password_request_is_recognized(self):
        calls = []
        def invoke(arguments, data, timeout):
            calls.append((arguments, data))
            if '-n' in arguments:
                return 1, b'', b'sudo-rs: interactive authentication is required'
            marker = ast.literal_eval(re.search(r'buffer.write\((b[^;]+?)\);', arguments[-1]).group(1))
            return 0, marker + b'{"ok":true}', b''
        original_exists = os.path.exists
        patches = (patch.object(REMOTE, 'trusted_program', side_effect=lambda path: path),
                   patch.object(REMOTE.os.path, 'exists', side_effect=lambda path: path == '/usr/bin/sudo' or original_exists(path)),
                   patch.object(REMOTE, 'source_code', return_value='pass'), patch.object(REMOTE, 'command', side_effect=invoke))
        with patches[0], patches[1], patches[2], patches[3]:
            self.error(lambda: REMOTE.elevate({'op': 'inspect'}, self.fixture.login), 'needs_sudo')
            self.assertTrue(REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'Private fixture password'}, self.fixture.login)['ok'])
        self.assertEqual(len(calls), 3)
        self.assertIn('-S', calls[2][0])
        self.assertTrue(calls[2][1].startswith(b'Private fixture password\n'))
        self.assertNotIn('Private fixture password', repr(calls[2][0]))

    def test_doas_runs_without_password_or_explains(self):
        calls = []
        allowed = [True]
        def invoke(arguments, data, timeout):
            calls.append((arguments, data))
            if not allowed[0]:
                return 1, b'', b'doas: Authentication required'
            marker = ast.literal_eval(re.search(r'buffer.write\((b[^;]+?)\);', arguments[-1]).group(1))
            return 0, marker + b'{"ok":true}', b''
        original_exists = os.path.exists
        patches = (patch.object(REMOTE, 'trusted_program', side_effect=lambda path: path),
                   patch.object(REMOTE.os.path, 'exists', side_effect=lambda path: path == '/usr/bin/doas' or ('sudo' not in path and 'doas' not in path and original_exists(path))),
                   patch.object(REMOTE, 'source_code', return_value='pass'), patch.object(REMOTE, 'command', side_effect=invoke))
        with patches[0], patches[1], patches[2], patches[3]:
            self.assertTrue(REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'Private fixture password'}, self.fixture.login)['ok'])
            self.assertEqual(calls[0][0][:3], ['/usr/bin/doas', '-n', '--'])
            self.assertIn('-I', calls[0][0])
            self.assertNotIn(b'Private fixture password', calls[0][1])
            self.assertNotIn('Private fixture password', repr(calls[0][0]))
            allowed[0] = False
            with self.assertRaises(REMOTE.Error) as raised:
                REMOTE.elevate({'op': 'inspect', 'sudoPassword': 'Private fixture password'}, self.fixture.login)
            self.assertEqual(raised.exception.code, 'denied')
            self.assertIn('doas', str(raised.exception))
        self.assertEqual(len(calls), 2)

    def test_sudo_is_preferred_over_doas(self):
        calls = []
        def invoke(arguments, data, timeout):
            calls.append(arguments)
            marker = ast.literal_eval(re.search(r'buffer.write\((b[^;]+?)\);', arguments[-1]).group(1))
            return 0, marker + b'{"ok":true}', b''
        original_exists = os.path.exists
        patches = (patch.object(REMOTE, 'trusted_program', side_effect=lambda path: path),
                   patch.object(REMOTE.os.path, 'exists', side_effect=lambda path: path in ('/usr/local/bin/sudo', '/usr/bin/doas') or ('sudo' not in path and 'doas' not in path and original_exists(path))),
                   patch.object(REMOTE, 'source_code', return_value='pass'), patch.object(REMOTE, 'command', side_effect=invoke))
        with patches[0], patches[1], patches[2], patches[3]:
            self.assertTrue(REMOTE.elevate({'op': 'inspect'}, self.fixture.login)['ok'])
        self.assertEqual(calls[0][0], '/usr/local/bin/sudo')

    def test_privileged_unconfirmed_result_not_retried(self):
        calls = []
        def invoke(arguments, data, timeout):
            calls.append(arguments)
            match = re.search(r'buffer.write\((b[^;]+?)\);', arguments[-1])
            return 0, ast.literal_eval(match.group(1)) + b'incomplete', b''
        original_exists = os.path.exists
        with patch.object(REMOTE, 'trusted_program', side_effect=lambda path: path), patch.object(REMOTE.os.path, 'exists', side_effect=lambda path: path == '/usr/bin/sudo' or original_exists(path)), patch.object(REMOTE, 'source_code', return_value='pass'), patch.object(REMOTE, 'command', side_effect=invoke):
            self.error(lambda: REMOTE.elevate({'op': 'stage', 'sudoPassword': 'fixture'}, self.fixture.login), 'uncertain')
        self.assertEqual(len(calls), 1)

    def test_root_cli_does_not_call_sudo(self):
        runtime = MagicMock()
        runtime.inspect.return_value = ({'ok': True, 'user': 'root'}, {})
        output = BytesIO()
        with patch.object(REMOTE.os, 'geteuid', return_value=0), patch.object(REMOTE.os, 'umask'), patch.object(REMOTE.resource, 'setrlimit'), patch.object(REMOTE, 'context', return_value={'uid': 0}), patch.object(REMOTE, 'Runtime', return_value=runtime), patch.object(REMOTE, 'elevate') as elevated, patch.object(REMOTE.sys, 'argv', ['engine']), patch.object(REMOTE.sys, 'stdin', SimpleNamespace(buffer=BytesIO(b'{"op":"inspect","sudoPassword":"unused"}'))), patch.object(REMOTE.sys, 'stdout', SimpleNamespace(buffer=output)):
            REMOTE.main()
            elevated.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), {'ok': True, 'user': 'root'})

    def test_reload_waits_for_new_owned_listener(self):
        f = self.fixture
        f.install()
        values = [{'socket:[1]'}, {'socket:[1]'}, {'socket:[2]'}]
        with patch.object(REMOTE, 'owned_listeners', side_effect=values), patch.object(REMOTE.os, 'kill') as killed, patch.object(REMOTE.time, 'sleep'):
            REMOTE.Runtime.reload(f)
            killed.assert_called_once_with(f.daemon['process']['pid'], REMOTE.signal.SIGHUP)
        with patch.object(REMOTE, 'owned_listeners', return_value=set()), patch.object(REMOTE.os, 'kill') as killed:
            self.error(lambda: REMOTE.Runtime.reload(f))
            killed.assert_not_called()

    def test_readback_integrity_failure_never_reloads(self):
        f = self.fixture
        f.install()
        original = os.replace
        corrupted = False
        def corrupt(source, destination, **arguments):
            nonlocal corrupted
            original(source, destination, **arguments)
            if destination == 'authorized_keys' and not corrupted:
                corrupted = True
                f.authorized.write_text('CORRUPT\n')
        with patch.object(REMOTE.os, 'replace', side_effect=corrupt):
            self.error(f.begin, 'changed')
        self.assertEqual(f.authorized.read_text(), 'CORRUPT\n')
        self.assertEqual(f.reloads, [])
        records = list(pathlib.Path(f.state_root).glob('*/state.json'))
        self.assertEqual(len(records), 1)
        self.assertEqual(json.loads(records[0].read_text())['phase'], 'rollback_conflict')

    def test_detached_watchdog_restores_expired_keys(self):
        f = self.fixture
        f.install()
        f.guard_launcher = None
        try:
            f.guard_capability()
        except REMOTE.Error as error:
            self.skipTest(str(error))
        children = []
        original = subprocess.Popen
        def launch(*arguments, **keywords):
            child = original(*arguments, **keywords)
            if '--watchdog' in arguments[0]:
                children.append(child)
            return child
        system_python = '/usr/bin/python3'
        if not pathlib.Path(system_python).is_file():
            self.skipTest('System Python is unavailable.')
        trusted = REMOTE.trusted_program
        def fixture_python(path):
            return os.path.realpath(system_python) if path == system_python else trusted(path)
        with patch.object(REMOTE.sys, 'executable', system_python), patch.object(REMOTE, 'trusted_program', side_effect=fixture_python), patch.object(REMOTE.subprocess, 'Popen', side_effect=launch):
            token = f.begin()
        state = f.state(token)
        state['deadline'] = time.monotonic() + 0.05
        f.write_state(token, state)
        deadline = time.monotonic() + 5
        while pathlib.Path(f.state_root, token).exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        for child in children:
            self.assertEqual(child.wait(timeout=5), 0)
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        self.assertFalse(pathlib.Path(f.state_root, token).exists())

    def migration(self, removed=None):
        f=self.fixture; f.install(OLD+'\r\n# original\r\n')
        f.options['authorizedkeysfile']='.ssh/authorized_keys .ssh/authorized_keys2 .ssh/extra_keys .ssh/absent_keys'
        a=pathlib.Path(f.home,'.ssh/authorized_keys2'); b=pathlib.Path(f.home,'.ssh/extra_keys')
        a.write_bytes(('from="127.0.0.1",no-pty '+OLD+' restricted\r\n'+NEW+'\r\n').encode()); a.chmod(0o640)
        b.write_bytes(('# extra\n'+NEW+'\n').encode()); b.chmod(0o600)
        primary=f.authorized.read_bytes().decode(); kept=a.read_bytes().decode()
        rows=[] if removed is None else removed
        kept=''.join(line for i,line in enumerate(kept.splitlines(True)) if i not in rows)
        desired=primary+kept+b.read_bytes().decode()+'# Nito\r\n'
        changes=[{'path':str(a),'delete':True,'remove_lines':rows}, {'path':str(f.authorized),'content':desired}, {'path':str(b),'delete':True,'remove_lines':[]}]
        return a,b,desired,changes

    def test_general_migration_commit_confirm(self):
        f=self.fixture; a,b,desired,changes=self.migration()
        public,internal=f.inspect(); self.assertEqual(set(public['migration_paths']),{str(a),str(b)})
        self.assertEqual(len(public['files']),3); self.assertEqual(len(internal['files']),4)
        token=f.begin(changes=changes)
        self.assertTrue(a.exists() and b.exists()); self.assertIn('from="127.0.0.1",no-pty',f.authorized.read_text())
        f.op(token,'commit'); self.assertFalse(a.exists() or b.exists())
        self.assertEqual(f.authorized.read_bytes(),desired.encode()); f.op(token,'confirm')
        self.assertEqual(f.state(token)['phase'],'confirmed')

    def test_multi_migration_rollback_preserves_metadata_and_order(self):
        f=self.fixture; a,b,desired,changes=self.migration()
        before={p:(p.read_bytes(),p.stat().st_mode&0o777) for p in (f.authorized,a,b)}
        token=f.begin(changes=changes); f.op(token,'commit'); f.op(token,'rollback')
        for path,(content,mode) in before.items():
            self.assertEqual(path.read_bytes(),content); self.assertEqual(path.stat().st_mode&0o777,mode)

    def test_migration_explicit_removal_and_opaque_retention(self):
        f=self.fixture; a,b,desired,changes=self.migration([0]); token=f.begin(changes=changes)
        f.op(token,'commit'); self.assertNotIn('no-pty',f.authorized.read_text()); self.assertIn('# extra',f.authorized.read_text())
        f.op(token,'rollback'); self.assertIn('no-pty',a.read_text())

    def test_migration_refuses_lost_or_weakened_restricted_lines(self):
        f=self.fixture; a,b,desired,changes=self.migration(); changes[1]['content']=desired.replace('from="127.0.0.1",no-pty ','')
        self.error(lambda:f.begin(changes=changes)); self.assertTrue(a.exists() and b.exists())

    def test_migration_duplicate_sources_are_counted(self):
        f=self.fixture; a,b,desired,changes=self.migration(); changes[1]['content']=desired.replace(NEW+'\n','',1)
        self.error(lambda:f.begin(changes=changes))

    def test_migration_cannot_remove_comment_indices(self):
        f=self.fixture; a,b,desired,changes=self.migration(); changes[2]['remove_lines']=[0]
        self.error(lambda:f.begin(changes=changes)); self.assertTrue(b.exists())

    def test_migration_arbitrary_or_canonical_delete_is_rejected(self):
        f=self.fixture; a,b,desired,changes=self.migration(); changes[0]['path']=str(f.authorized)
        self.error(lambda:f.begin(changes=changes))

    def test_migration_hidden_missing_path_created_after_stage(self):
        f=self.fixture; a,b,desired,changes=self.migration(); token=f.begin(changes=changes)
        extra=pathlib.Path(f.home,'.ssh/absent_keys'); extra.write_text('# administrator\n'); extra.chmod(0o600)
        self.error(lambda:f.op(token,'commit'),'changed')
        self.assertEqual(extra.read_text(),'# administrator\n'); self.assertIn(NEW,f.authorized.read_text())
        self.assertEqual(f.state(token)['phase'],'rollback_conflict')

    def test_migration_recreated_alternate_preserves_canonical_access(self):
        f=self.fixture; a,b,desired,changes=self.migration(); token=f.begin(changes=changes); f.op(token,'commit')
        a.write_text('# administrator recreation\n'); a.chmod(0o600)
        self.error(lambda:f.op(token,'rollback'),'changed')
        self.assertEqual(a.read_text(),'# administrator recreation\n'); self.assertIn(NEW,f.authorized.read_text())

    def test_migration_recreation_immediately_after_unlink_is_not_adopted(self):
        f=self.fixture; a,b,desired,changes=self.migration(); token=f.begin(changes=changes); unlink=REMOTE.os.unlink
        def intercept(path,*args,**kwargs):
            result=unlink(path,*args,**kwargs)
            if path==a.name:
                a.write_text('# recreated\n'); a.chmod(0o600)
            return result
        with patch.object(REMOTE.os,'unlink',side_effect=intercept):
            self.error(lambda:f.op(token,'commit'),'changed')
        self.assertEqual(a.read_text(),'# recreated\n'); self.assertIn(NEW,f.authorized.read_text())

    def test_migration_interrupted_deletion_recovers_from_saved_journal(self):
        f=self.fixture; a,b,desired,changes=self.migration(); before={p:p.read_bytes() for p in (f.authorized,a,b)}
        token=f.begin(changes=changes); state=f.state(token)
        state['files'][str(a)]['deletion_pending']=True; f.write_state(token,state); a.unlink()
        f.op(token,'rollback')
        for path,data in before.items(): self.assertEqual(path.read_bytes(),data)

    def test_physical_line_indices_preserve_unicode_comment(self):
        f=self.fixture; a,b,desired,changes=self.migration()
        content='# note\u2028not a line\r\n'+NEW+'\r\n'
        a.write_bytes(content.encode()); changes[0]['remove_lines']=[1]
        changes[1]['content']=f.authorized.read_bytes().decode()+'# note\u2028not a line\r\n'+b.read_text()+'# Nito\n'
        token=f.begin(changes=changes); f.op(token,'commit'); self.assertIn('# note\u2028not a line',f.authorized.read_text())

    def test_selected_key_hidden_in_comment_cannot_prove_retention(self):
        f=self.fixture; f.install('# note\u2028'+NEW+'\n')
        self.error(lambda:f.begin(changes=[],selected=NEW))

    def test_missing_authentication_settings_stop_preflight(self):
        f=self.fixture
        for key in ('passwordauthentication','kbdinteractiveauthentication','pubkeyauthentication','permitemptypasswords','authenticationmethods'):
            value=f.options.pop(key)
            with patch.object(f,'writable_probe') as probe:
                self.error(f.inspect,'unsupported'); probe.assert_not_called()
            f.options[key]=value

    def test_unknown_authentication_values_stop_preflight(self):
        f=self.fixture; f.options['kbdinteractiveauthentication']='unknown'; self.error(f.inspect,'unsupported')

    def test_conditional_password_aliases_stop_preflight(self):
        f=self.fixture
        for setting in ('PasswordAuthentication yes','KbdInteractiveAuthentication yes','ChallengeResponseAuthentication yes','SKeyAuthentication yes','PasswordAuthentication no','AuthorizedKeysFile .ssh/other'):
            pathlib.Path(f.daemon['config']).write_text('Match Address 127.0.0.2\n '+setting+'\n')
            self.error(f.inspect,'unsupported')

    def test_universal_literal_user_rules_and_global_includes_supported(self):
        f=self.fixture; config=pathlib.Path(f.daemon['config']); inc=config.parent/'included.conf'
        inc.write_text('PasswordAuthentication yes\n')
        config.write_text('Include '+str(inc)+'\nMatch User '+f.login['user']+'\n PasswordAuthentication no\n KbdInteractiveAuthentication no\n')
        self.assertTrue(f.inspect()[0]['ok'])

    def test_conditional_include_cannot_hide_authentication_overrides(self):
        f=self.fixture; config=pathlib.Path(f.daemon['config']); inc=config.parent/'included.conf'; inc.write_text('PasswordAuthentication yes\n')
        config.write_text('Match User '+f.login['user']+'\n Include '+str(inc)+'\n'); self.error(f.inspect,'unsupported')

    def test_password_policy_checked_again_after_reload(self):
        f=self.fixture; f.install(); token=f.begin(); f.op(token,'commit'); reload=f.reload
        sshd=f.sshd; reloaded=False
        def change():
            nonlocal reloaded
            reload(); reloaded=True
        def settings(testing=False, alternate=None):
            result=sshd(testing,alternate)
            if reloaded and not testing: result.pop('kbdinteractiveauthentication',None)
            return result
        with patch.object(f,'reload',side_effect=change), patch.object(f,'sshd',side_effect=settings):
            self.error(lambda:f.op(token,'disable_password'))
        self.assertNotEqual(f.state(token)['phase'],'password_disabled')

    def test_migration_external_deletion_before_unlink_is_not_reversed(self):
        f=self.fixture; a,b,desired,changes=self.migration(); token=f.begin(changes=changes); unlink=REMOTE.os.unlink
        def remove(path,*args,**kwargs):
            if path==a.name:
                unlink(path,*args,**kwargs)
            return unlink(path,*args,**kwargs)
        with patch.object(REMOTE.os,'unlink',side_effect=remove):
            self.error(lambda:f.op(token,'commit'),'changed')
        self.assertFalse(a.exists()); self.assertIn(NEW,f.authorized.read_text())

    def test_missing_delete_directory_never_falls_back_to_current_directory(self):
        f=self.fixture; a,b,desired,changes=self.migration(); token=f.begin(changes=changes)
        state=f.state(token); parent=REMOTE.parent_fd
        def missing(path,*args,**kwargs):
            return None if path==str(a) else parent(path,*args,**kwargs)
        with patch.object(REMOTE,'parent_fd',side_effect=missing), patch.object(REMOTE.os,'unlink') as unlink:
            self.error(lambda:f.remove(str(pathlib.Path(f.state_root,token)),state,str(a)),'changed')
            unlink.assert_not_called()
        self.assertTrue(a.exists())

class CompatibilityTests(unittest.TestCase):
    setUp = RemoteTests.setUp
    tearDown = RemoteTests.tearDown
    error = RemoteTests.error
    def report(self, line, **changes):
        settings = dict(self.fixture.options)
        settings.update(changes)
        return self.fixture.key_report(line, self.fixture.key_capabilities(settings))

    @staticmethod
    def typed(algorithm, fields):
        values = [algorithm.encode()] + fields
        raw = b''.join(struct.pack('>I', len(value)) + value for value in values)
        return algorithm + ' ' + base64.b64encode(raw).decode()

    @classmethod
    def rsa(cls, bits):
        return cls.typed('ssh-rsa', [b'\x01\x00\x01', b'\x00\x80' + b'\x31' * (bits // 8 - 1)])

    def test_version_identifies_actual_binary_and_legacy_usage(self):
        for code, output, error, version in (
            (0, b'', b'OpenSSH_10.0p2, OpenSSL 3.5\n', 'OpenSSH_10.0p2'),
            (1, b'', b'unknown option -- V\nOpenSSH_7.4p1, OpenSSL 1.0\nusage: sshd ...', 'OpenSSH_7.4p1'),
            (0, b'OpenSSH_9.2\n', b'', 'OpenSSH_9.2')):
            with self.subTest(version=version), patch.object(REMOTE, 'command', return_value=(code, output, error)) as run:
                self.assertEqual(REMOTE.Runtime.server_version(self.fixture), version)
                run.assert_called_once_with([self.fixture.daemon['process']['executable'], '-V'])
        for output in (b'Dropbear v2025.89', b'OpenSSH_9.9 OpenSSH_8.2', b''):
            with patch.object(REMOTE, 'command', return_value=(1, output, b'')):
                self.error(lambda: REMOTE.Runtime.server_version(self.fixture), 'unsupported')

    def test_effective_algorithm_policy_required_and_legacy_name_supported(self):
        f = self.fixture
        for policy in ('', '+ssh-ed25519', '^ssh-ed25519', '-ssh-rsa', 'ssh-ed25519,,ssh-rsa', 'ssh-ed25519 bad', ','.join(['x'] * 1025)):
            with self.subTest(policy=policy[:40]):
                self.error(lambda: f.key_capabilities(dict(f.options, pubkeyacceptedalgorithms=policy)), 'unsupported')
        settings = dict(f.options)
        settings['pubkeyacceptedkeytypes'] = settings.pop('pubkeyacceptedalgorithms')
        caps = f.key_capabilities(settings)
        self.assertEqual(caps['option'], 'pubkeyacceptedkeytypes')
        self.assertEqual(f.key_report(OLD, caps)['status'], 'allowed')
        settings.pop('pubkeyacceptedkeytypes')
        self.error(lambda: f.key_capabilities(settings), 'unsupported')

    def test_signature_policy_without_crypto_downgrades(self):
        self.assertEqual(self.report(OLD)['status'], 'allowed')
        self.assertEqual(self.report(OLD, pubkeyacceptedalgorithms='rsa-sha2-512')['status'], 'unsupported')
        self.assertEqual(self.report(OLD, pubkeyacceptedalgorithms='ssh-*,!ssh-ed25519')['status'], 'unsupported')
        self.assertEqual(self.report(self.rsa(4096), pubkeyacceptedalgorithms='rsa-sha2-512')['status'], 'allowed')
        self.assertEqual(self.report(self.rsa(4096), pubkeyacceptedalgorithms='rsa-sha2-256')['status'], 'allowed')
        self.assertEqual(self.report(self.rsa(4096), pubkeyacceptedalgorithms='ssh-rsa')['status'], 'unsupported')
        self.assertEqual(self.report(self.typed('ssh-dss', [b'x'] * 4), pubkeyacceptedalgorithms='ssh-dss')['status'], 'unsupported')

    def test_security_key_and_server_build_capability(self):
        sk = self.typed('sk-ssh-ed25519@openssh.com', [b'x' * 32, b'ssh:'])
        self.assertEqual(self.report(sk)['status'], 'allowed')
        with patch.object(self.fixture, 'algorithm_supported', return_value=False):
            self.assertIn('running OpenSSH', self.report(sk)['reason'])
        future = self.typed('ssh-future-fixture', [b'x' * 32])
        self.assertEqual(self.report(future)['status'], 'unsupported')
        cert = self.typed('ssh-ed25519-cert-v01@openssh.com', [b'x' * 32])
        self.assertEqual(self.report(cert)['status'], 'unknown')

    def test_rsa_minimum_and_fips_policy(self):
        for bits, expected in ((2048, 'unsupported'), (3072, 'allowed'), (4096, 'allowed')):
            self.assertEqual(self.report(self.rsa(bits), requiredrsasize='3072')['status'], expected)
        for value in ('0', '-1', 'abc', '999999'):
            self.error(lambda: self.fixture.key_capabilities(dict(self.fixture.options, requiredrsasize=value)), 'unsupported')
        read = pathlib.Path.read_text
        exists = pathlib.Path.exists
        path = '/proc/sys/crypto/fips_enabled'
        def present(item):
            return True if str(item) == path else exists(item)
        def contents(item, *args, **kwargs):
            return '1\n' if str(item) == path else read(item, *args, **kwargs)
        with patch.object(pathlib.Path, 'exists', present), patch.object(pathlib.Path, 'read_text', contents):
            self.assertIn('FIPS', self.report(OLD)['reason'])
            self.assertEqual(self.report(self.rsa(1024))['status'], 'unsupported')
            self.assertEqual(self.report(self.rsa(4096))['status'], 'allowed')

    def test_actual_binary_algorithm_probe_is_read_only_and_cached(self):
        f = self.fixture
        with patch.object(REMOTE, 'command', return_value=(0, b'', b'')) as run:
            self.assertTrue(REMOTE.Runtime.algorithm_supported(f, 'rsa-sha2-512', 'pubkeyacceptedalgorithms'))
            self.assertTrue(REMOTE.Runtime.algorithm_supported(f, 'rsa-sha2-512', 'pubkeyacceptedalgorithms'))
            run.assert_called_once_with([f.daemon['process']['executable'], '-t', '-o', 'pubkeyacceptedalgorithms=rsa-sha2-512'] + f.daemon['arguments'])
        with patch.object(REMOTE, 'command', return_value=(255, b'', b'unsupported')):
            self.assertFalse(REMOTE.Runtime.algorithm_supported(f, 'sk-ssh-ed25519@openssh.com', 'pubkeyacceptedkeytypes'))

    def test_new_unsupported_key_refused_before_publication(self):
        f = self.fixture
        f.install()
        unsupported = self.rsa(2048)
        f.options['pubkeyacceptedalgorithms'] = 'ssh-ed25519'
        self.error(lambda: f.begin(OLD + '\n' + unsupported + '\n', selected=OLD), 'unsupported')
        self.assertEqual(f.authorized.read_text(), OLD + '\n')
        self.assertFalse(list(pathlib.Path(f.state_root).glob('*/state.json')))
        self.error(lambda: f.begin(unsupported + '\n', selected=unsupported), 'unsupported')

    def test_existing_unsupported_key_retained_or_explicitly_removed(self):
        f = self.fixture
        old = self.rsa(2048)
        f.install(OLD + '\n' + old + '\n')
        f.options['pubkeyacceptedalgorithms'] = 'ssh-ed25519'
        public, unused = f.inspect([NEW])
        statuses = {value['algorithm']: value['status'] for value in public['key_support'].values()}
        self.assertEqual(statuses, {'ssh-rsa': 'unsupported', 'ssh-ed25519': 'allowed'})
        token = f.begin(OLD + '\n' + old + '\n# Nito\n', selected=OLD)
        f.op(token, 'commit')
        self.assertIn(old, f.authorized.read_text())
        f.op(token, 'rollback')
        token = f.begin(OLD + '\n', selected=OLD)
        f.op(token, 'commit')
        self.assertNotIn(old, f.authorized.read_text())
        f.op(token, 'confirm')

    def test_compatibility_inputs_and_policy_change(self):
        f = self.fixture
        f.install()
        public, unused = f.inspect([NEW])
        self.assertEqual(public['server_software'], 'OpenSSH_9.9p2')
        self.assertEqual(len(public['key_support']), 2)
        for values in ({}, [1], ['x' * 65537], ['x'] * 4097):
            self.error(lambda: f.inspect(values), 'unsupported')
        f.options['pubkeyacceptedalgorithms'] = 'ssh-ed25519'
        self.error(lambda: f.stage({'snapshot': public['snapshot'], 'changes': [], 'test_key': OLD}), 'changed')
        f.options['pubkeyauthentication'] = 'no'
        self.error(f.inspect, 'unsupported')

    def test_socket_activation_does_not_claim_verified_reload(self):
        f = self.fixture
        with patch.object(pathlib.Path, 'read_text', return_value='systemd'), patch.object(REMOTE, 'owned_listeners', return_value={'socket:[1]'}):
            allowed, reason = f.password_capability(f.options)
        self.assertFalse(allowed)
        self.assertIn('Socket-activated', reason)

    def test_openrc_watchdog_requires_independent_session(self):
        f = self.fixture
        f.guard_launcher = None
        with patch.object(pathlib.Path, 'read_text', side_effect=['init', '0::/system.slice/sshd.service\n']):
            f.guard_capability()
        with patch.object(pathlib.Path, 'read_text', side_effect=['init', '0::/user.slice/user@1000.service/session-2.scope\n']):
            self.error(f.guard_capability, 'unsupported')
        with patch.object(pathlib.Path, 'read_text', return_value='systemd'), patch.object(REMOTE.shutil, 'which', return_value=None):
            self.error(f.guard_capability, 'unsupported')

    def test_selinux_missing_label_tools_stops_before_new_file(self):
        f = self.fixture
        with patch.object(REMOTE, 'selinux_enabled', return_value=True), patch.object(REMOTE.shutil, 'which', return_value=None):
            self.error(lambda: f.writable_probe(str(f.authorized)), 'unsupported')
        self.assertFalse(f.authorized.exists())

    def test_connection_penalties_are_observed_without_disabling_them(self):
        delay = REMOTE.Runtime.public_offer_delay
        self.assertEqual(delay({}, 'OpenSSH_9.7p1'), 0)
        self.assertEqual(delay({'persourcepenalties': 'no'}, 'OpenSSH_10.0p2'), 0)
        defaults = 'crash:90 authfail:5 noauth:1 grace-exceeded:10 refuseconnection:10 max:600 min:15'
        self.assertEqual(delay({'persourcepenalties': defaults}, 'OpenSSH_10.0p2'), 12)
        self.assertEqual(delay({'persourcepenalties': 'authfail:0.5 noauth:0.1 grace-exceeded:1 min:2'}, 'OpenSSH_10.6p2'), 3)
        self.assertEqual(delay({'persourcepenalties': 'authfail:0 noauth:0 grace-exceeded:0 min:1'}, 'OpenSSH_10.0p2'), 0)
        for value in (None, '', 'yes', 'authfail:5 noauth:1 min:15', defaults + ' noauth:2', defaults.replace('min:15', 'min:5'), defaults.replace('authfail:5', 'authfail:1m')):
            settings = {} if value is None else {'persourcepenalties': value}
            self.error(lambda: delay(settings, 'OpenSSH_10.0p2'), 'unsupported')
        f = self.fixture
        f.install()
        public, unused = f.inspect()
        f.options['persourcepenalties'] = defaults
        self.error(lambda: f.stage({'snapshot': public['snapshot'], 'test_key': OLD, 'changes': []}), 'changed')
        self.assertEqual(f.authorized.read_text(), OLD + '\n')

if __name__ == '__main__':
    unittest.main()
