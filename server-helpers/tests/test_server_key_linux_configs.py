import importlib.util
import os
import pathlib
import pwd
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_server_key_remote', ROOT / 'src/server_key_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)

class NativeLinuxConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sshd = shutil.which('sshd')
        cls.keygen = shutil.which('ssh-keygen')
        if not cls.sshd or not cls.keygen:
            raise unittest.SkipTest('Native OpenSSH server and ssh-keygen are required.')
        cls.temporary = tempfile.TemporaryDirectory(prefix='nito-native-sshd-')
        cls.root = pathlib.Path(cls.temporary.name)
        cls.host_key = cls.root / 'host_key'
        generated = subprocess.run([cls.keygen, '-q', '-t', 'ed25519', '-N', '', '-f', str(cls.host_key)],
                                   capture_output=True, timeout=15)
        if generated.returncode:
            cls.temporary.cleanup()
            raise RuntimeError('Could not generate the isolated OpenSSH host key: ' + generated.stderr.decode(errors='replace'))
        cls.account = pwd.getpwuid(os.getuid())

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, 'temporary'):
            cls.temporary.cleanup()

    def write(self, path, content):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        path.chmod(0o600)
        return path

    def fixture(self, name, flavor='plain', options=()):
        root = self.root / name
        config = root / 'etc/ssh/sshd_config'
        included = []
        prefix = ''
        if flavor == 'dropin':
            dropin = self.write(root / 'etc/ssh/sshd_config.d/10-site.conf', 'MaxAuthTries 4\n')
            included.append(dropin)
            prefix = 'Include ' + str(dropin.parent / '*.conf') + '\n'
        elif flavor == 'policy':
            policy = self.write(root / 'etc/crypto-policies/back-ends/opensshserver.config',
                                'Ciphers aes256-gcm@openssh.com,aes128-ctr\n'
                                'MACs hmac-sha2-256\n'
                                'PubkeyAcceptedAlgorithms rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n')
            dropin = self.write(root / 'etc/ssh/sshd_config.d/50-redhat.conf', 'Include ' + str(policy) + '\n')
            included.extend((dropin, policy))
            prefix = 'Include ' + str(dropin.parent / '*.conf') + '\n'
        elif flavor == 'vendor':
            site = self.write(root / 'etc/ssh/sshd_config.d/10-site.conf', 'MaxAuthTries 4\n')
            vendor = self.write(root / 'usr/etc/ssh/sshd_config.d/50-vendor.conf', 'MaxAuthTries 6\n')
            included.extend((site, vendor))
            prefix = 'Include ' + str(site.parent / '*.conf') + '\nInclude ' + str(vendor.parent / '*.conf') + '\n'
        content = prefix + (
            'HostKey ' + str(self.host_key) + '\n'
            'PidFile ' + str(root / 'sshd.pid') + '\n'
            'UsePAM no\nUseDNS no\nPubkeyAuthentication yes\n'
            'PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n'
            'PermitEmptyPasswords no\nAuthenticationMethods any\n'
            'AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\n'
            'StrictModes yes\n')
        self.write(config, content)
        login = {'uid': os.getuid(), 'gid': os.getgid(), 'user': self.account.pw_name,
                 'home': str(root / 'home'), 'connection': {'client': '127.0.0.1', 'client_port': 43210,
                 'server': '127.0.0.1', 'server_port': 2222}}
        daemon = {'process': {'pid': os.getpid(), 'executable': self.sshd, 'uid': os.getuid(), 'start': 'fixture'},
                  'config': str(config), 'arguments': list(options) + ['-f', str(config)]}
        return REMOTE.Runtime(login, daemon, str(root / 'state')), config, included, content

    def test_named_distribution_configuration_matrix(self):
        layouts = [('RHEL-8', 'plain'), ('RHEL-9', 'policy'), ('SUSE', 'vendor'),
                   ('Debian', 'dropin'), ('Ubuntu', 'dropin'), ('Raspberry-Pi-OS', 'dropin'),
                   ('Fedora', 'policy'), ('Arch-Linux', 'dropin'), ('AlmaLinux', 'policy')]
        for name, flavor in layouts:
            with self.subTest(configuration=name):
                runtime, config, included, original = self.fixture(name, flavor)
                self.assertEqual(runtime.sshd(True), {})
                settings = runtime.sshd()
                self.assertEqual(settings['pubkeyauthentication'], 'yes')
                self.assertEqual(settings['passwordauthentication'], 'yes')
                self.assertEqual(settings['kbdinteractiveauthentication'], 'yes')
                self.assertEqual(settings['authenticationmethods'], 'any')
                self.assertEqual(settings['authorizedkeysfile'], '.ssh/authorized_keys .ssh/authorized_keys2')
                if flavor in ('vendor', 'dropin'):
                    self.assertEqual(settings['maxauthtries'], '4')
                if flavor == 'policy':
                    self.assertEqual(settings['ciphers'], 'aes256-gcm@openssh.com,aes128-ctr')
                    self.assertEqual(settings['pubkeyacceptedalgorithms'], 'rsa-sha2-512,rsa-sha2-256,ssh-ed25519')
                graph = REMOTE.config_graph(str(config), os.getuid())
                self.assertEqual(set(graph['files']), {str(config)} | {str(path) for path in included})
                candidate = runtime.password_candidate(settings)
                self.assertIn('\nMatch User ' + self.account.pw_name + '\n', candidate)
                self.assertEqual(config.read_text(encoding='utf-8'), original)
                self.assertFalse(list(config.parent.glob('.nito-check-*')))
                self.assertFalse((config.parents[2] / 'sshd.pid').exists())

    def test_legacy_redhat_crypto_command_line(self):
        runtime, config, _, original = self.fixture('RHEL-8-cli')
        policy = [('Ciphers', 'aes256-gcm@openssh.com,aes128-ctr'),
                  ('MACs', 'hmac-sha2-256'), ('KexAlgorithms', 'curve25519-sha256'),
                  ('HostKeyAlgorithms', 'ssh-ed25519'),
                  ('PubkeyAcceptedKeyTypes', 'rsa-sha2-512,rsa-sha2-256,ssh-ed25519')]
        title = 'sshd: ' + self.sshd + ' -D -f ' + str(config)
        title += ''.join(' -o' + name + '=' + value for name, value in policy)
        title += ' [listener] 0 of 10-100 startups'
        detected, arguments = REMOTE.daemon_arguments({'arguments': [title]})
        self.assertEqual(detected, str(config))
        runtime.daemon['arguments'] = arguments
        self.assertEqual(runtime.sshd(True), {})
        settings = runtime.sshd()
        for name, value in policy:
            key = 'pubkeyacceptedalgorithms' if name == 'PubkeyAcceptedKeyTypes' else name.lower()
            self.assertEqual(settings[key], value)
        runtime.password_candidate(settings)
        self.assertEqual(config.read_text(encoding='utf-8'), original)

    def test_native_invalid_configuration_is_rejected(self):
        runtime, config, _, original = self.fixture('invalid')
        self.write(config, original + 'NitoUnknownDirective yes\n')
        with self.assertRaises(REMOTE.Error):
            runtime.sshd(True)
        with self.assertRaises(REMOTE.Error):
            runtime.sshd()

    def test_native_match_precedence_blocks_password_change(self):
        runtime, config, _, original = self.fixture('match-precedence')
        original += '\nMatch User ' + self.account.pw_name + '\n    PasswordAuthentication yes\n    KbdInteractiveAuthentication yes\n'
        self.write(config, original)
        settings = runtime.sshd()
        with self.assertRaisesRegex(REMOTE.Error, 'Earlier Match rules'):
            runtime.password_candidate(settings)
        self.assertEqual(config.read_text(encoding='utf-8'), original)
        self.assertFalse(list(config.parent.glob('.nito-check-*')))

    def test_native_multi_factor_policy_is_preserved(self):
        runtime, config, _, original = self.fixture('multi-factor')
        original = original.replace('AuthenticationMethods any', 'AuthenticationMethods publickey,password')
        self.write(config, original)
        settings = runtime.sshd()
        self.assertEqual(settings['authenticationmethods'], 'publickey,password')
        allowed, reason = runtime.password_capability(settings)
        self.assertFalse(allowed)
        self.assertIn('additional authentication methods', reason)
        self.assertEqual(config.read_text(encoding='utf-8'), original)
        self.assertFalse(list(config.parent.glob('.nito-check-*')))

if __name__ == '__main__':
    unittest.main()
