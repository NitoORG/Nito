import base64
import datetime
import json
import subprocess
import pwd
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
import unittest.mock
import zlib

if os.name != 'posix':
    if __name__ == '__main__':
        sys.exit(0)
    raise unittest.SkipTest('The remote server helper targets Linux.')

SRC = Path(__file__).resolve().parents[1] / 'src'
packed = base64.b64encode(zlib.compress((SRC / 'server_system_remote.py').read_bytes(), 9)).decode()
topic = base64.b64encode(zlib.compress((SRC / 'server_mail_remote.py').read_bytes(), 9)).decode()
SOURCE = ("import base64,zlib\n_nito_entry=__name__\n__name__='nito_system'\n"
          "exec(compile(zlib.decompress(base64.b64decode(b'" + packed + "')),'<nito-system>','exec'))\n"
          "__name__=_nito_entry\nexec(compile(zlib.decompress(base64.b64decode(b'" + topic + "')),'<nito-mail>','exec'))\n")
module = {'__name__': 'nito_mail_test', '__nito_source__': SOURCE}
exec(compile(SOURCE, '<test>', 'exec'), module)
Mail, Error, sha512_crypt = module['Mail'], module['Error'], module['sha512_crypt']
PUBLIC = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'q' * 300 + 'IDAQAB'

def dns_reply(query, records):
    ident, flags, count = struct.unpack('!HHH', query[:6])
    offset, labels = 12, []
    while query[offset]:
        labels.append(query[offset + 1:offset + 1 + query[offset]].decode())
        offset += 1 + query[offset]
    qtype = struct.unpack('!H', query[offset + 1:offset + 3])[0]
    question = query[12:offset + 5]
    name = '.'.join(labels).lower()
    answers = records.get((name, qtype))
    if answers is None:
        return struct.pack('!HHHHHH', ident, 0x8183, 1, 0, 0, 0) + question
    body = b''
    for answer in answers:
        if qtype == 1:
            data = socket.inet_aton(answer)
        elif qtype in (12, 15):
            encoded = b''.join(bytes([len(part)]) + part.encode() for part in answer.split('.')) + b'\0'
            data = (struct.pack('!H', 10) if qtype == 15 else b'') + encoded
        else:
            raw = answer.encode()
            data = b''.join(bytes([len(raw[index:index + 255])]) + raw[index:index + 255] for index in range(0, len(raw), 255))
        body += struct.pack('!HHHIH', 0xC00C, qtype, 1, 60, len(data)) + data
    return struct.pack('!HHHHHH', ident, 0x8180, 1, len(answers), 0, 0) + question + body

def _run(arguments, data=None, timeout=20):
    result = subprocess.run(arguments, input=data, capture_output=True, timeout=timeout)
    return result.returncode, result.stdout, result.stderr

class FakeDns(threading.Thread):
    def __init__(self, records):
        super().__init__(daemon=True)
        self.records = records
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(5)

    def run(self):
        while True:
            try:
                query, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            self.sock.sendto(dns_reply(query, self.records), peer)

FRESH = {'myhostname': 'mail.example.org', 'mail_version': '3.8.6', 'queue_directory': '/var/spool/postfix', 'relayhost': '',
         'inet_interfaces': 'all'}
SERVICES = 'smtp       inet  n       -       y       -       -       smtpd\npickup     unix  n       -       y       60      1       pickup\n'
AUTH = '#!include auth-deny.conf.ext\n!include auth-system.conf.ext\n#!include auth-sql.conf.ext\n'
MAIN = 'protocols = imap\n!include conf.d/*.conf\n!include_try local.conf\n'

class Fake:
    def __init__(self, postfix=None, services=SERVICES, dovecot='2.3.21 (47349e2482)'):
        self.postfix, self.services, self.dovecot, self.calls = dict(postfix or FRESH), services, dovecot, []

    def __call__(self, arguments, data=None, timeout=20):
        self.calls.append(list(arguments))
        name, rest = os.path.basename(arguments[0]), arguments[1:]
        if name == 'postconf':
            rest = rest[2:]
            if rest == ['-n']:
                hidden = ('mail_version', 'queue_directory')
                return 0, ''.join('%s = %s\n' % item for item in self.postfix.items() if item[0] not in hidden).encode(), b''
            if rest[:1] == ['-h']:
                return 0, (self.postfix.get(rest[1], '') + '\n').encode(), b''
            if rest == ['-M']:
                return 0, self.services.encode(), b''
            return 0, b'', b''
        if name == 'dovecot' and rest == ['--version']:
            return 0, (self.dovecot + '\n').encode(), b''
        if name == 'doveconf':
            return 0, b'dovecot\n', b''
        if name == 'openssl' and rest[0] == 'genpkey':
            Path(rest[rest.index('-out') + 1]).write_text('-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n')
        if name == 'openssl' and rest[0] == 'pkey':
            return 0, ('-----BEGIN PUBLIC KEY-----\n' + PUBLIC + '\n-----END PUBLIC KEY-----\n').encode(), b''
        return 0, b'', b''

class MailTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        programs = self.root / 'bin'
        programs.mkdir()
        for name in ('postconf', 'postfix', 'dovecot', 'doveconf', 'doveadm', 'sendmail', 'openssl', 'opendkim'):
            (programs / name).write_text('#!/bin/sh\n')
        (self.root / 'etc/dovecot/conf.d').mkdir(parents=True)
        (self.root / 'etc/dovecot/conf.d/10-auth.conf').write_text(AUTH)
        (self.root / 'etc/dovecot/dovecot.conf').write_text(MAIN)
        (self.root / 'etc/postfix').mkdir(parents=True)
        self.fake = Fake()

    def tearDown(self):
        self.folder.cleanup()

    def mail(self, fake=None):
        return Mail({}, root=str(self.root), run=fake or self.fake, trusted=lambda path: path, programs=(str(self.root / 'bin'),),
                    owner=os.geteuid())

    def record(self, **extra):
        data = {'version': 1, 'hostname': 'mail.example.org', 'maxSize': 25, 'certificate': 'self', 'tls': '1.2',
                'ports': {'smtp': True, 'submission': True, 'submissions': False}, 'domains': ['example.org'],
                'mailboxes': {'anna@example.org': {'hash': sha512_crypt('Anna password 1', 'abcdefghabcdefgh'), 'quota': 5, 'disabled': False}}}
        data.update(extra)
        (self.root / 'etc/nito-mail').mkdir(parents=True, exist_ok=True)
        (self.root / 'etc/nito-mail/state.json').write_text(json.dumps(data))
        return data

    def test_sha512_crypt_matches_openssl(self):
        self.assertEqual(sha512_crypt('secret', 'abcdefgh', 5000),
                         '$6$abcdefgh$ltjgWl6579NluT/Vi1nwEvcil.G5Nbc4NiXZaNGStk8PSwGfQv72N2CKPPrVACtLtip/cZ/1GM/O6IND4WQhG.')
        self.assertEqual(sha512_crypt('Pass word with spaces, and a long tail to pass sixty four bytes of input!!', 'saltsaltsaltsalt', 5000),
                         '$6$saltsaltsaltsalt$c0G5QhdxtKDoYc6nG55VaCiiMUjEWqYOM05J5ILslUu6.9pgColGgeAo3PUthHdvaw3inidw5tnt8LmflT2i//')
        self.assertEqual(sha512_crypt('w\u00f6rd:pa$s', 'x1', 5000),
                         '$6$x1$mLTVQBOIm6mnJlDqHuNwXHc5afhnznXV0iPUKhWw8FX8uu4.6yrP8kXBeQH/b1L7mD/xplAR2.Xo747oizeK10')
        self.assertEqual(sha512_crypt('Correct horse 1', 'QWERTYUIOPasdfgh'),
                         '$6$rounds=50000$QWERTYUIOPasdfgh$/86xZS3AciO90uht4hu5bt/1x8MLaYN42Kr2Yb5i9TIOjtZMrjNAHbjzQN6Dd4WX1fq1Stxf.NtE3ViHrJMkR.')
        self.assertRegex(module['new_hash']('x' * 12), module['HASH'])

    def test_fresh_server_can_be_set_up(self):
        state = self.mail().mail_state()
        self.assertTrue(state['postfix'] and state['dovecot'])
        self.assertFalse(state['managed'])
        self.assertEqual(state['foreign'], [])
        self.assertEqual(state['settings']['hostname'], 'mail.example.org')
        self.assertEqual(state['dovecotVersion'], '2.3.21')
        self.assertEqual(len(state['snapshot']), 64)

    def test_mail_queue(self):
        (self.root / 'bin/postqueue').write_text('#!/bin/sh\n')
        lines = [{'queue_name': 'deferred', 'queue_id': 'ABC123', 'arrival_time': 1765999000, 'message_size': 1520, 'sender': 'root@mail.example.org',
                  'recipients': [{'address': 'me@proton.me', 'delay_reason': 'connect to mail.protonmail.ch[1.2.3.4]:25: Connection timed out'}]},
                 {'queue_name': 'active', 'queue_id': 'DEF456', 'arrival_time': 1765999100, 'message_size': 800, 'sender': '',
                  'recipients': [{'address': 'a@example.net'}, {'address': 'b@example.net'}]}]
        answer = '\n'.join(json.dumps(line) for line in lines) + '\nnot json\n'

        def run(arguments, data=None, timeout=20):
            if os.path.basename(arguments[0]) == 'postqueue':
                self.fake.calls.append(list(arguments))
                return 0, answer.encode(), b''
            return self.fake(arguments, data, timeout)
        mail = self.mail(run)
        tried = []
        mail.connect_port = lambda host, port, timeout: tried.append((host, port)) or False
        state = mail.mail_state()
        self.assertEqual([item['id'] for item in state['queue']], ['DEF456', 'ABC123'])
        deferred = state['queue'][1]
        self.assertEqual((deferred['queue'], deferred['sender'], deferred['size'], deferred['arrival']), ('deferred', 'root@mail.example.org', 1520, 1765999000))
        self.assertEqual(deferred['recipients'], [{'address': 'me@proton.me', 'reason': 'connect to mail.protonmail.ch[1.2.3.4]:25: Connection timed out'}])
        self.assertEqual(state['queue'][0]['recipients'], [{'address': 'a@example.net', 'reason': ''}, {'address': 'b@example.net', 'reason': ''}])
        self.assertIn(['%s/postqueue' % (self.root / 'bin'), '-j'], self.fake.calls)
        self.assertEqual(state['port25'], 'closed')
        self.assertEqual(tried, [('1.2.3.4', 25), ('gmail-smtp-in.l.google.com', 25)])
        cache = self.root / 'run/nito-mail.port25'
        (self.root / 'run').mkdir(exist_ok=True)
        tried.clear()
        self.assertEqual(mail.mail_state()['port25'], 'closed')
        self.assertEqual(len(tried), 2)
        tried.clear()
        self.assertEqual(mail.mail_state()['port25'], 'closed')
        self.assertEqual(tried, [])
        cache.unlink()
        mail.connect_port = lambda host, port, timeout: tried.append((host, port)) or host == 'gmail-smtp-in.l.google.com'
        self.assertEqual(mail.mail_state()['port25'], 'open')
        answer = ''
        self.assertEqual(state['snapshot'], mail.mail_state()['snapshot'])
        self.assertNotIn('port25', mail.mail_state())
        mail = self.mail(lambda arguments, data=None, timeout=20: (1, b'', b'postqueue: illegal option j') if 'postqueue' in arguments[0]
                         else self.fake(arguments, data, timeout))
        self.assertIsNone(mail.mail_state()['queue'])
        (self.root / 'bin/postsuper').write_text('#!/bin/sh\n')
        mail = self.mail()
        with self.assertRaises(Error) as refused:
            mail.mail_clearqueue({}, {'managed': False})
        self.assertEqual(refused.exception.code, 'refused')
        self.record()
        mail.mail_clearqueue({}, {'managed': True})
        self.assertEqual(self.fake.calls[-1], ['%s/postsuper' % (self.root / 'bin'), '-d', 'ALL'])
        (self.root / 'bin/postqueue').write_text('#!/bin/sh\n')
        before = {'managed': True, 'queue': [{'id': 'ABC123', 'queue': 'deferred'}, {'id': 'DEF456', 'queue': 'active'}]}
        mail.mail_queueretry({'id': 'ABC123'}, before)
        self.assertEqual(self.fake.calls[-1], ['%s/postqueue' % (self.root / 'bin'), '-i', 'ABC123'])
        mail.mail_queuedelete({'id': 'DEF456'}, before)
        self.assertEqual(self.fake.calls[-1], ['%s/postsuper' % (self.root / 'bin'), '-d', 'DEF456'])
        for kind, name, code in (('queueretry', 'DEF456', 'unsupported'), ('queuedelete', 'GONE99', 'changed'), ('queuedelete', 'ALL', 'unsupported'),
                                 ('queuedelete', '-d ALL', 'unsupported'), ('queueretry', 7, 'unsupported')):
            with self.subTest(kind=kind, name=name):
                with self.assertRaises(Error) as caught:
                    getattr(mail, 'mail_' + kind)({'id': name}, before)
                self.assertEqual(caught.exception.code, code)

    def test_mail_setup_outside_nito_is_left_alone(self):
        (self.root / 'etc/postfix/vdomains').write_text('# domains\nexample.net OK\n')
        fake = Fake(dict(FRESH, relayhost='[smtp.example.net]:587', virtual_mailbox_domains='hash:/etc/postfix/vdomains'))
        self.assertEqual(self.mail(fake).mail_state()['foreign'], ['relayhost', 'virtual_mailbox_domains'])
        for name in ('virtual', 'transport', 'relay'):
            (self.root / ('etc/postfix/' + name)).write_text('# see man 5 %s\n\n' % name)
        suse = dict(FRESH, virtual_alias_domains='lmdb:/etc/postfix/virtual', transport_maps='lmdb:/etc/postfix/transport',
                    relay_domains='$mydestination, lmdb:/etc/postfix/relay', smtpd_sasl_type='cyrus', smtpd_sasl_auth_enable='no',
                    mailbox_transport='', relayhost='')
        self.assertEqual(self.mail(Fake(suse)).mail_state()['foreign'], [])
        (self.root / 'etc/postfix/transport').write_text('example.net smtp:[relay.example.net]\n')
        self.assertEqual(self.mail(Fake(suse)).mail_state()['foreign'], ['transport_maps'])
        (self.root / 'etc/postfix/transport').unlink(); (self.root / 'etc/postfix/transport.lmdb').write_text('x')
        self.assertEqual(self.mail(Fake(suse)).mail_state()['foreign'], ['transport_maps'])
        self.assertEqual(self.mail(Fake(dict(suse, smtpd_sasl_auth_enable='yes'))).mail_state()['foreign'], ['smtpd_sasl_type', 'transport_maps'])
        fake = Fake(services=SERVICES + 'submission inet n       -       y       -       -       smtpd\n')
        self.assertEqual(self.mail(fake).mail_state()['foreign'], ['submission/inet'])
        (self.root / 'etc/dovecot/conf.d/10-auth.conf').write_text(AUTH + '!include auth-sql.conf.ext\n')
        self.assertIn('dovecot auth-sql.conf.ext', self.mail().mail_state()['foreign'])
        mail = self.mail()
        with self.assertRaises(Error) as caught:
            mail.mail_server({}, mail.mail_state())
        self.assertEqual(caught.exception.code, 'refused')

    def test_dovecot_settings_for_both_versions(self):
        mail = self.mail()
        account = SimpleNamespace(pw_uid=996, pw_gid=995)
        account.pw_name = 'vmail'
        data = {'dovecot': dict(module['DOVECOT_DEFAULTS'], warn=False), 'ports': {}}
        mail.configure_dovecot(data, account, (2, 3, 21), '/etc/nito-mail/tls/cert.pem', '/etc/nito-mail/tls/key.pem')
        old = (self.root / 'etc/dovecot/conf.d/99-nito.conf').read_text()
        self.assertIn('#!include auth-system.conf.ext', (self.root / 'etc/dovecot/conf.d/10-auth.conf').read_text())
        self.assertIn('#!include auth-deny.conf.ext', (self.root / 'etc/dovecot/conf.d/10-auth.conf').read_text())
        for line in ('first_valid_uid = 996', 'last_valid_uid = 996', 'ssl = required', 'ssl_cert = </etc/nito-mail/tls/cert.pem',
                     'disable_plaintext_auth = yes', 'mail_location = maildir:~/Maildir', '    port = 0',
                     '  unix_listener /var/spool/postfix/private/auth {', '  unix_listener /var/spool/postfix/private/dovecot-lmtp {'):
            self.assertIn(line + '\n', old)
        self.assertLess(old.index('  deny = yes'), old.index('  args = scheme=SHA512-CRYPT /etc/dovecot/nito-users'))
        mail.configure_dovecot({'dovecot': dict(data['dovecot'], tls='1.3')}, account, (2, 4, 1), '/c.pem', '/k.pem')
        new = (self.root / 'etc/dovecot/conf.d/99-nito.conf').read_text()
        self.assertIn('protocol lmtp {\n  auth_username_format = %{user|lower}\n}\n', new)
        for line in ('auth_allow_cleartext = no', 'passdb nito-deny {', 'passdb passwd-file {', '  passwd_file_path = /etc/dovecot/nito-users',
                     'mail_driver = maildir', 'mail_path = %{home}/Maildir', 'ssl_server_cert_file = /c.pem', 'ssl_min_protocol = TLSv1.3',
                     'quota "User quota" {'):
            self.assertIn(line + '\n', new)
        self.assertLess(new.index('passdb nito-deny {'), new.index('passdb passwd-file {'))
        self.assertNotIn('ssl_cert ', new)
        self.assertNotIn('mail_location', new)
        os.unlink(self.root / 'etc/dovecot/dovecot.conf')
        mail.configure_dovecot(data, account, (2, 4, 1), '/c.pem', '/k.pem')
        self.assertTrue((self.root / 'etc/dovecot/dovecot.conf').read_text().splitlines()[1].startswith('dovecot_config_version = '))

    def test_reload_failure_restores_mailboxes(self):
        mail = self.mail()
        data = self.record()
        mail.vmail = lambda: SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid(), pw_name='vmail')
        mail.running = lambda name: False
        mail.save_mailboxes(data)
        files = [self.root / module[name] for name in ('USERS_FILE', 'DENY_FILE', 'STATE_FILE')]
        files.extend((self.root / module['MAPS_DIR']).iterdir())
        previous = {p: p.read_bytes() for p in files}
        mail.running = lambda name: True
        mail.service = unittest.mock.Mock(side_effect=Error('reload', 'refused'))
        data['mailboxes'].clear()
        with self.assertRaises(Error):
            mail.save_mailboxes(data)
        mail.service.assert_called_once_with('postfix', 'reload')
        self.assertEqual(previous, {p: p.read_bytes() for p in files})

    def test_enable_failure(self):
        mail = self.mail()
        (self.root / 'run/systemd/system').mkdir(parents=True)
        mail.tool = lambda name: name
        mail.text = lambda *args: (1, '', 'failed')
        mail.daemon = unittest.mock.Mock()
        with self.assertRaises(Error):
            mail.service('postfix', 'start', True)
        mail.daemon.assert_not_called()

    def test_user_files(self):
        mail = self.mail()
        account = SimpleNamespace(pw_uid=996, pw_gid=995, pw_name='vmail')
        data = self.record()
        data['mailboxes']['bob@example.org'] = {'hash': sha512_crypt('Bob password 2', 'abcdefghabcdefgh'), 'quota': 0, 'disabled': True}
        mail.write_users(data, account, (2, 3, 21))
        users = (self.root / 'etc/dovecot/nito-users').read_text().splitlines()
        self.assertTrue(users[0].startswith('#'))
        self.assertTrue(users[1].startswith('anna@example.org:{SHA512-CRYPT}$6$rounds=50000$abcdefghabcdefgh$'))
        self.assertTrue(users[1].endswith(':996:995::/var/vmail/example.org/anna::userdb_quota_rule=*:storage=5G'))
        self.assertTrue(users[2].endswith(':996:995::/var/vmail/example.org/bob::'))
        self.assertEqual((self.root / 'etc/dovecot/nito-deny').read_text().splitlines()[1:], ['bob@example.org'])
        mail.write_users(data, account, (2, 4, 1))
        self.assertIn('userdb_quota_storage_size=5G', (self.root / 'etc/dovecot/nito-users').read_text())
        before = os.stat(self.root / 'etc/dovecot/nito-users').st_mtime
        data['mailboxes']['anna@example.org']['hash'] = sha512_crypt('Anna password 2', 'abcdefghabcdefgh')
        mail.write_users(data, account, (2, 4, 1))
        self.assertGreater(int(os.stat(self.root / 'etc/dovecot/nito-users').st_mtime), int(before))
        mail.write_maps(data)
        self.assertEqual((self.root / 'etc/postfix/nito/senders').read_text().splitlines()[1:],
                         ['anna@example.org anna@example.org', 'bob@example.org bob@example.org'])
        self.assertEqual((self.root / 'etc/postfix/nito/domains').read_text().splitlines()[1:], ['example.org OK'])

    def test_first_setup_record(self):
        mail = self.mail()
        mail.apply_all = lambda data, first: setattr(self, 'applied', (data, first))
        mail.open_ports = lambda ports: True
        before = mail.mail_state()
        mail.mail_server({'hostname': 'mail.example.org', 'maxSize': 25, 'certificate': 'self', 'tls': '1.2',
                          'ports': {'smtp': True, 'submission': True, 'submissions': False}, 'domains': []}, before)
        data, first = self.applied
        self.assertTrue(first)
        self.assertEqual((data['dkim'], data['dkimKeys'], data['dovecot']), (False, {}, dict(module['DOVECOT_DEFAULTS'])))

    def test_server_request_is_checked(self):
        self.record()
        mail = self.mail()
        mail.apply_all = lambda data, first: setattr(self, 'applied', data)
        before = mail.mail_state()
        good = {'hostname': 'mail.example.org', 'maxSize': 50, 'certificate': 'self', 'tls': '1.3',
                'ports': {'smtp': True, 'submission': True, 'submissions': True}, 'domains': ['example.org', 'example.net']}
        for change, code in (({'hostname': 'mail'}, 'invalid'), ({'maxSize': 30}, 'invalid'), ({'certificate': 'le:other'}, 'invalid'),
                             ({'ports': {'smtp': True}}, 'invalid'), ({'domains': ['Example.org']}, 'invalid'),
                             ({'domains': ['example.org', 'example.org']}, 'invalid'), ({'domains': ['mail.example.org', 'example.org']}, 'invalid'),
                             ({'domains': ['example.net']}, 'refused'), ({'dkim': 'yes'}, 'invalid')):
            with self.subTest(change=change):
                with self.assertRaises(Error) as caught:
                    mail.mail_server(dict(good, **change), before)
                self.assertEqual(caught.exception.code, code)
        mail.open_ports = lambda ports: self.__dict__.setdefault('opened', ports) is not None
        self.assertEqual(mail.mail_server(good, before), {'firewallWarning': False})
        self.assertEqual(self.opened, [25, 587, 465, 993])
        self.assertEqual(self.applied['domains'], ['example.net', 'example.org'])
        self.assertEqual(self.applied['tls'], '1.3')
        self.assertIn('anna@example.org', self.applied['mailboxes'])

    def test_mailbox_requests(self):
        data = self.record()
        mail = self.mail()
        saved = []
        mail.save_mailboxes = lambda changed: saved.append(json.loads(json.dumps(changed)))
        before = mail.mail_state()
        self.assertNotIn('hash', json.dumps(before))
        self.assertEqual(before['mailboxes'], [{'address': 'anna@example.org', 'quota': 5, 'disabled': False, 'used': -1}])
        for action, code in (({'address': 'Bob@example.org'}, 'invalid'), ({'address': 'bob..x@example.org'}, 'invalid'),
                             ({'address': 'bob@example.net'}, 'invalid'), ({'address': 'anna@example.org'}, 'changed'),
                             ({'address': 'bob@example.org', 'password': 'short'}, 'invalid'),
                             ({'address': 'bob@example.org', 'password': 'long enough\n'}, 'invalid'),
                             ({'address': 'bob@example.org', 'quota': 10241}, 'invalid'), ({'address': 'bob@example.org', 'quota': -1}, 'invalid'),
                             ({'address': 'bob@example.org', 'quota': '5'}, 'invalid'), ({'address': 'bob@example.org', 'quota': True}, 'invalid')):
            with self.subTest(action=action):
                with self.assertRaises(Error) as caught:
                    mail.mail_mailbox(dict({'password': 'long enough', 'quota': 5}, **action), before)
                self.assertEqual(caught.exception.code, code)
        mail.mail_mailbox({'address': 'bob@example.org', 'password': 'Bob password 2', 'quota': 0}, before)
        self.assertRegex(saved[-1]['mailboxes']['bob@example.org']['hash'], module['HASH'])
        self.assertEqual(saved[-1]['mailboxes']['bob@example.org']['quota'], 0)
        mail.mail_disable({'address': 'anna@example.org'}, before)
        self.assertTrue(saved[-1]['mailboxes']['anna@example.org']['disabled'])
        mail.mail_edit({'address': 'anna@example.org', 'quota': 10}, before)
        self.assertEqual(saved[-1]['mailboxes']['anna@example.org']['quota'], 10)
        mail.mail_edit({'address': 'anna@example.org', 'quota': 37}, before)
        self.assertEqual(saved[-1]['mailboxes']['anna@example.org']['quota'], 37)
        old = data['mailboxes']['anna@example.org']['hash']
        mail.mail_password({'address': 'anna@example.org', 'password': 'Anna password 9'}, before)
        self.assertNotEqual(saved[-1]['mailboxes']['anna@example.org']['hash'], old)
        with self.assertRaises(Error):
            mail.mail_delete({'address': 'anna@example.org'}, before)
        (self.root / 'var/vmail/example.org/anna/Maildir').mkdir(parents=True)
        mail.mail_delete({'address': 'anna@example.org', 'removeMail': True}, before)
        self.assertNotIn('anna@example.org', saved[-1]['mailboxes'])
        self.assertFalse((self.root / 'var/vmail/example.org').exists())

    def test_remove_domain(self):
        self.record()
        mail = self.mail()
        applied = []
        mail.apply_all = lambda data, first: applied.append(json.loads(json.dumps(data)))
        before = mail.mail_state()
        for action in ({'domain': 'other.org'}, {'domain': 'example.org', 'extra': 1}, {'domain': 1}):
            with self.assertRaises(Error):
                mail.mail_removedomain(dict({'kind': 'removedomain'}, **action), before)
        (self.root / 'var/vmail/example.org/anna/Maildir/cur').mkdir(parents=True)
        (self.root / 'var/vmail/example.org/anna/Maildir/cur/1').write_text('mail')
        mail.mail_removedomain({'kind': 'removedomain', 'domain': 'example.org'}, before)
        self.assertEqual((applied[-1]['domains'], applied[-1]['mailboxes']), ([], {}))
        self.assertFalse((self.root / 'var/vmail/example.org').exists())

    def test_requests_need_the_shown_state(self):
        self.record()
        mail = self.mail()
        with self.assertRaises(Error) as caught:
            mail.handle_mail({'op': 'apply', 'snapshot': '0' * 64, 'action': {'kind': 'disable', 'address': 'anna@example.org'}})
        self.assertEqual(caught.exception.code, 'changed')
        snapshot = mail.mail_state()['snapshot']
        with self.assertRaises(Error) as caught:
            mail.handle_mail({'op': 'apply', 'snapshot': snapshot, 'action': {'kind': 'apply_all'}})
        self.assertEqual(caught.exception.code, 'unsupported')
        with self.assertRaises(Error) as caught:
            self.mail().handle_mail({'op': 'apply', 'snapshot': snapshot, 'action': {'kind': 'testmail', 'to': 'not an address'}})
        self.assertEqual(caught.exception.code, 'invalid')
        with self.assertRaises(Error) as caught:
            mail.mail_testmail({'to': 'me@example.net', 'domain': 'other.example'}, mail.mail_state())
        self.assertEqual(caught.exception.code, 'unsupported')
        sent = []
        run = self.fake
        mail = self.mail(lambda arguments, data=None, timeout=20: sent.append((arguments, data)) or (0, b'', b'')
                         if os.path.basename(arguments[0]) == 'sendmail' else run(arguments, data, timeout))
        mail.mail_testmail({'to': 'me@example.net', 'domain': 'example.org'}, mail.mail_state())
        arguments, data = sent[-1]
        self.assertEqual(arguments[1:], ['-i', '-f', 'postmaster@example.org', '--', 'me@example.net'])
        self.assertIn(b'From: Nito <postmaster@example.org>', data)

    def test_postfix_settings(self):
        mail = self.mail()
        data = self.record(ports={'smtp': False, 'submission': True, 'submissions': True}, tls='1.3', maxSize=50)
        mail.configure_postfix(data, '/c.pem', '/k.pem')
        calls = [call[3:] for call in self.fake.calls if os.path.basename(call[0]) == 'postconf' and call[3:4] not in (['-n'], ['-h'])]
        settings = dict(item.split('=', 1) for item in next(call for call in calls if call[0] == '-e')[1:])
        self.assertEqual(settings['smtpd_relay_restrictions'], 'permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination')
        self.assertEqual(settings['mynetworks'], '127.0.0.0/8 [::1]/128')
        self.assertEqual(settings['smtpd_tls_protocols'], '>=TLSv1.3')
        self.assertEqual(settings['message_size_limit'], str(50 * 1024 * 1024))
        self.assertEqual(settings['smtpd_sasl_auth_enable'], 'no')
        self.assertIn(['-M#', 'smtp/inet'], calls)
        self.assertIn(['-M', '587/inet=587 inet n - - - - smtpd'], calls)
        options = [call for call in calls if call[0] == '-P']
        self.assertIn('465/inet/smtpd_tls_wrappermode=yes', options[1])
        self.assertIn('587/inet/smtpd_sender_restrictions=reject_sender_login_mismatch', options[0])
        fake = Fake(dict(FRESH, mail_version='3.5.18'))
        self.mail(fake).configure_postfix(dict(data, tls='1.2'), '/c.pem', '/k.pem')
        change = next(call for call in fake.calls if '-e' in call)
        self.assertIn('smtpd_tls_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1', change)

    def test_dovecot_window_settings(self):
        mail = self.mail()
        account = SimpleNamespace(pw_uid=996, pw_gid=995, pw_name='vmail')
        wanted = dict(module['DOVECOT_DEFAULTS'], imap=True, imaps=False, warn=True)
        mail.configure_dovecot({'dovecot': wanted}, account, (2, 3, 21), '/c.pem', '/k.pem')
        text = (self.root / 'etc/dovecot/conf.d/99-nito.conf').read_text()
        self.assertIn('  inet_listener imap {\n    port = 143\n', text)
        self.assertIn('  inet_listener imaps {\n    port = 0\n', text)
        self.assertIn('  quota_warning = storage=90%% quota-warning 90 %u\n', text)
        self.assertIn('  executable = script /etc/nito-mail/quota-warning.sh\n', text)
        self.assertTrue((self.root / 'etc/nito-mail/quota-warning.sh').read_text().startswith('#!/bin/sh\n'))
        mail.configure_dovecot({'dovecot': dict(wanted, rev2=True)}, account, (2, 4, 2), '/c.pem', '/k.pem')
        text = (self.root / 'etc/dovecot/conf.d/99-nito.conf').read_text()
        self.assertIn('  warning warn-90 {\n    quota_storage_percentage = 90\n', text)
        self.assertIn('imap4rev2_enabled = yes\n', text)
        self.record()
        mail.apply_all = lambda data, first: setattr(self, 'applied', data)
        before = mail.mail_state()
        self.assertEqual(before['dovecotSettings'], dict(module['DOVECOT_DEFAULTS']))
        for change in ({'imaps': False, 'imap': False}, {'rev2': True}, {'quota': 3}, {'tls': '1.1'}, {'warn': 'yes'}):
            with self.subTest(change=change):
                with self.assertRaises(Error) as caught:
                    mail.mail_dovecot(dict(module['DOVECOT_DEFAULTS'], **change), before)
                self.assertEqual(caught.exception.code, 'invalid')
        mail.mail_dovecot(dict(module['DOVECOT_DEFAULTS'], imap=True, quota=10), before)
        self.assertEqual(self.applied['dovecot']['quota'], 10)
        self.assertEqual(mail.wanted_ports(self.applied), [25, 587, 993, 143])

    def test_opendkim_settings(self):
        mail = self.mail()
        (self.root / 'etc/opendkim.conf').write_text('Syslog yes\nUserID opendkim\nPidFile /run/opendkim/other.pid\nSocket local:/run/x.sock\n')
        data = self.record(dkim=True, domains=['example.org', 'example.net'])
        account = SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid(), pw_name='opendkim')
        with unittest.mock.patch.object(module['pwd'], 'getpwnam', return_value=account):
            saved = mail.keep(['etc/opendkim.conf'])
            mail.configure_opendkim(data, 'etc/opendkim.conf', saved)
        config = (self.root / 'etc/opendkim.conf').read_text()
        for line in ('Socket inet:8891@127.0.0.1', 'PidFile /run/opendkim/other.pid', 'Mode s', 'KeyTable file:/etc/nito-mail/dkim/keytable',
                     'SigningTable refile:/etc/nito-mail/dkim/signingtable'):
            self.assertIn(line + '\n', config)
        self.assertNotIn('local:/run/x.sock', config)
        self.assertIn('Socket local:/run/x.sock', (self.root / 'etc/nito-mail/backup/etc_opendkim.conf').read_text())
        self.assertEqual(data['dkimKeys'], {'example.org': PUBLIC, 'example.net': PUBLIC})
        self.assertIn('nito._domainkey.example.net example.net:nito:/etc/nito-mail/dkim/example.net.private\n',
                      (self.root / 'etc/nito-mail/dkim/keytable').read_text())
        self.assertIn('*@example.org nito._domainkey.example.org\n', (self.root / 'etc/nito-mail/dkim/signingtable').read_text())
        change = next(call for call in self.fake.calls if os.path.basename(call[0]) == 'postconf' and '-e' in call)
        self.assertIn('smtpd_milters=inet:127.0.0.1:8891', change)
        fake = Fake(dict(FRESH, smtpd_milters='inet:127.0.0.1:8891'))
        self.mail(fake).configure_opendkim(dict(data, dkim=False), 'etc/opendkim.conf', {})
        self.assertTrue(any('-X' in call for call in fake.calls))
        fake = Fake(dict(FRESH, smtpd_milters='inet:127.0.0.1:11332'))
        self.mail(fake).configure_opendkim(dict(data, dkim=False), 'etc/opendkim.conf', {})
        self.assertFalse(any('-X' in call for call in fake.calls))

    def test_dns_records(self):
        records = {('mail.example.org', 1): ['203.0.113.10'], ('10.113.0.203.in-addr.arpa', 12): ['mail.example.org'],
                   ('example.org', 15): ['mail.example.org'], ('example.org', 16): ['google-site-verification=abc', 'v=spf1 -all'],
                   ('_dmarc.example.org', 16): ['v=DMARC1; p=none'], ('nito._domainkey.example.org', 16): ['v=DKIM1; k=rsa; p=' + PUBLIC]}
        server = FakeDns(records)
        server.start()
        try:
            (self.root / 'etc/resolv.conf').write_text('# test\nnameserver 127.0.0.1\noptions edns0\n')
            mail = self.mail()
            mail.dns_port = server.port
            data = self.record(dkim=True, dkimKeys={'example.org': PUBLIC})
            report = mail.dns_report(mail.load(), 'example.org')
            status = {item['record']: item['status'] for item in report['records']}
            self.assertEqual(status, {'PTR': 'correct', 'MX': 'correct', 'SPF': 'different', 'DKIM': 'correct', 'DMARC': 'correct'})
            spf = next(item for item in report['records'] if item['record'] == 'SPF')
            self.assertEqual((spf['value'], spf['found']), ('v=spf1 mx -all', ['v=spf1 -all']))
            records[('example.org', 16)] = ['v=spf1 mx -all']
            del records[('_dmarc.example.org', 16)]
            records[('nito._domainkey.example.org', 16)] = ['v=DKIM1; k=rsa; p=OTHER' + 'x' * 300]
            status = {item['record']: item['status'] for item in mail.dns_report(mail.load(), 'example.org')['records']}
            self.assertEqual((status['SPF'], status['DMARC'], status['DKIM']), ('correct', 'missing', 'different'))
            self.assertEqual(mail.dns_query('nito._domainkey.example.org', 'TXT')[0], ['v=DKIM1; k=rsa; p=OTHER' + 'x' * 300])
            status = {item['record']: item['status'] for item in mail.dns_report(dict(data, dkim=False), 'example.org')['records']}
            self.assertEqual(status['DKIM'], 'off')
            own = mail.server_dns(mail.load())
            self.assertEqual([(item['record'], item['status']) for item in own['records']], [('A', 'correct'), ('PTR', 'correct')])
            self.assertEqual(own['records'][0]['name'], 'mail.example.org')
            mail.login = {'server': '8.8.4.4'}
            self.assertEqual(mail.server_dns(mail.load())['records'][0]['status'], 'different')
            mail.login = {}
            reports = []
            mail.dns_report = lambda data, name, deadline=None: reports.append((name, deadline)) or {'domain': name, 'records': []}
            state = mail.mail_state({'op': 'inspect', 'dns': ['example.org']})
            self.assertEqual(list(state['dnsAll']), ['example.org'])
            self.assertIn('dnsServer', state)
            self.assertEqual(mail.mail_state({'op': 'inspect', 'dns': []})['dnsAll'], {})
            self.assertTrue(reports[-1][1])
            for wanted in (['other.org'], 'example.org', ['example.org', 'example.org'], ['example.org'] * 21, [1]):
                self.assertNotIn('dnsAll', mail.mail_state({'op': 'inspect', 'dns': wanted}))
            del mail.dns_report
            mail.dns_port = 9
            status = {item['record']: item['status'] for item in mail.dns_report(mail.load(), 'example.org')['records']}
            self.assertEqual(set(status.values()), {'unknown'})
        finally:
            server.sock.close()

    def test_firewall_ports(self):
        class Firewall(Fake):
            def __init__(self, kind, zones='public\n  interfaces: eth0\n', refuse=False):
                super().__init__()
                self.kind, self.zones, self.refuse = kind, zones, refuse

            def __call__(self, arguments, data=None, timeout=20):
                name = os.path.basename(arguments[0])
                if name == 'ufw':
                    self.calls.append(list(arguments))
                    if arguments[1:] == ['status']:
                        return 0, b'Status: active\n', b''
                    return (1 if self.refuse else 0), b'', b''
                if name == 'firewall-cmd':
                    self.calls.append(list(arguments))
                    if arguments[1:] == ['--state']:
                        return 0, b'running\n', b''
                    if arguments[1:] == ['--get-active-zones']:
                        return 0, self.zones.encode(), b''
                    if arguments[1].startswith('--get-zone-of-interface='):
                        return 0, b'external\n', b''
                    if arguments[1:] == ['--get-default-zone']:
                        return 0, b'public\n', b''
                    return 0, b'', b''
                if name == 'ip':
                    return 0, b'2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0\n', b''
                return super().__call__(arguments, data, timeout)

        for name in ('ufw', 'firewall-cmd', 'ip'):
            (self.root / 'bin' / name).write_text('#!/bin/sh\n')
        fake = Firewall('ufw')
        mail = self.mail(fake)
        mail.firewall_kind = lambda: ('ufw', True)
        self.assertTrue(mail.open_ports([25, 993]))
        self.assertEqual([call[1:] for call in fake.calls if os.path.basename(call[0]) == 'ufw'], [['allow', '25/tcp'], ['allow', '993/tcp']])
        fake = Firewall('ufw', refuse=True)
        mail = self.mail(fake)
        mail.firewall_kind = lambda: ('ufw', True)
        self.assertFalse(mail.open_ports([25]))
        fake = Firewall('firewalld')
        mail = self.mail(fake)
        mail.firewall_kind = lambda: ('firewalld', True)
        self.assertTrue(mail.open_ports([587]))
        added = [call[1:] for call in fake.calls if '--add-port=587/tcp' in call]
        self.assertEqual(added, [['--zone=public', '--add-port=587/tcp'], ['--permanent', '--zone=public', '--add-port=587/tcp']])
        fake = Firewall('firewalld', zones='public\n  interfaces: eth1\nexternal\n  interfaces: eth0\n')
        mail = Mail({'server': '203.0.113.10'}, root=str(self.root), run=fake, trusted=lambda path: path, programs=(str(self.root / 'bin'),),
                    owner=os.geteuid())
        mail.firewall_kind = lambda: ('firewalld', True)
        self.assertTrue(mail.open_ports([25]))
        self.assertIn(['--permanent', '--zone=external', '--add-port=25/tcp'], [call[1:] for call in fake.calls])
        for kind, active in (('none', False), ('ufw', False), ('nftables', True)):
            fake = Firewall(kind)
            mail = self.mail(fake)
            mail.firewall_kind = lambda kind=kind, active=active: (kind, active)
            self.assertTrue(mail.open_ports([25]))
            self.assertFalse([call for call in fake.calls if os.path.basename(call[0]) in ('ufw', 'firewall-cmd')])
        fake = Firewall('ufw')
        mail = Mail({'port': 587}, root=str(self.root), run=fake, trusted=lambda path: path, programs=(str(self.root / 'bin'),), owner=os.geteuid())
        mail.firewall_kind = lambda: ('ufw', True)
        self.assertTrue(mail.close_ports([465, 587, 22, 143]))
        self.assertEqual([call[1:] for call in fake.calls], [['delete', 'allow', '465/tcp'], ['delete', 'allow', '143/tcp']])
        fake = Firewall('firewalld')
        mail = self.mail(fake)
        mail.firewall_kind = lambda: ('firewalld', True)
        self.assertTrue(mail.close_ports([465]))
        self.assertEqual([call[1:] for call in fake.calls if '--remove-port=465/tcp' in call],
                         [['--zone=public', '--remove-port=465/tcp'], ['--permanent', '--zone=public', '--remove-port=465/tcp']])
        mail = self.mail()
        opened, closed = [], []
        mail.open_ports = lambda ports: opened.append(ports) or True
        mail.close_ports = lambda ports: closed.append(ports) or True
        data = self.record(ports={'smtp': True, 'submission': True, 'submissions': True}, dovecot=dict(module['DOVECOT_DEFAULTS']))
        before = dict(data, ports=dict(data['ports']))
        self.assertEqual(mail.firewall_ports(mail.wanted_ports(before), dict(data, ports={'smtp': True, 'submission': True, 'submissions': False})),
                         {'firewallWarning': False})
        self.assertEqual((opened[-1], closed[-1]), ([25, 587, 993], [465]))

    def test_every_distribution(self):
        mail = self.mail()
        mail.waits = lambda manager, tool: False
        expected = {
            'apt': ['/usr/bin/apt-get', '-y', '--no-remove', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold',
                    'install', 'postfix', 'dovecot-core', 'dovecot-imapd', 'dovecot-lmtpd'],
            'dnf': ['/usr/bin/dnf', '-y', 'install', 'postfix', 'dovecot'], 'yum': ['/usr/bin/yum', '-y', 'install', 'postfix', 'dovecot'],
            'microdnf': ['/usr/bin/microdnf', '-y', 'install', 'postfix', 'dovecot'],
            'zypper': ['/usr/bin/zypper', '--non-interactive', 'install', 'postfix', 'dovecot'],
            'pacman': ['/usr/bin/pacman', '-S', '--noconfirm', '--needed', 'postfix', 'dovecot'],
            'apk': ['/usr/bin/apk', '--wait', '3600', 'add', 'postfix', 'dovecot', 'dovecot-lmtpd'],
            'xbps': ['/usr/bin/xbps-install', '-S', '-y', 'postfix', 'dovecot'],
            'emerge': ['/usr/bin/emerge', '--quiet-build=y', '--noreplace', 'mail-mta/postfix', 'net-mail/dovecot']}
        tools = {'apt': 'apt-get', 'xbps': 'xbps-install'}
        for manager, command in expected.items():
            mail.manager = lambda manager=manager: (manager, '/usr/bin/' + tools.get(manager, manager))
            self.assertEqual(mail.install_plan()['command'], command, manager)
            self.assertTrue(mail.install_plan(module['DKIM_PACKAGES']) and mail.install_plan(module['CERTBOT_PACKAGES']), manager)
        mail.manager = lambda: ('tdnf', '/usr/bin/tdnf')
        self.assertIsNone(mail.install_plan())
        for name in ('xbps-query', 'xbps-remove'):
            (self.root / 'bin' / name).write_text('#!/bin/sh\n')
        (self.root / 'var/db/pkg/mail-mta/postfix-3.10.4').mkdir(parents=True)
        mail = self.mail(lambda arguments, data=None, timeout=20: (0 if arguments[-1] == 'postfix' else 1, b'', b'')
                         if os.path.basename(arguments[0]) == 'xbps-query' else self.fake(arguments, data, timeout))
        self.assertTrue(mail.package_installed('xbps', 'postfix') and not mail.package_installed('xbps', 'dovecot'))
        self.assertTrue(mail.package_installed('emerge', 'mail-mta/postfix') and not mail.package_installed('emerge', 'net-mail/dovecot'))
        mail.manager = lambda: ('xbps', '/usr/bin/xbps-install')
        self.assertEqual(mail.removal(['postfix', 'dovecot'], ())[1], ['%s/xbps-remove' % (self.root / 'bin'), '-y', 'postfix'])
        mail.manager = lambda: ('emerge', '/usr/bin/emerge')
        self.assertEqual(mail.removal(['mail-mta/postfix', 'net-mail/dovecot'], ())[1], ['/usr/bin/emerge', '--unmerge', 'mail-mta/postfix'])
        (self.root / 'bin/sv').write_text('#!/bin/sh\n')
        (self.root / 'etc/sv/postfix').mkdir(parents=True)
        (self.root / 'var/service').mkdir(parents=True)
        calls = []
        mail.daemon = lambda arguments, timeout=90: calls.append(arguments)
        (self.root / 'etc/sv/postfix/supervise').mkdir()
        ready = (self.root / 'etc/sv/postfix/supervise/ok')
        os.mkfifo(ready)
        self.addCleanup(os.close, os.open(ready, os.O_RDONLY | os.O_NONBLOCK))
        mail.service('postfix', 'stop')
        self.assertEqual(calls, [])
        mail.service('postfix', 'start', True)
        self.assertTrue(os.path.islink(self.root / 'var/service/postfix'))
        mail.service('postfix', 'reload')
        mail.service('postfix', 'restart')
        sv = '%s/sv' % (self.root / 'bin')
        link = str(self.root / 'var/service/postfix')
        self.assertEqual(calls, [[sv, '-w', '30', 'up', link], [sv, 'hup', link], [sv, '-w', '30', 'restart', link]])
        (self.root / 'sys/fs/selinux').mkdir(parents=True)
        (self.root / 'sys/fs/selinux/enforce').write_text('1')
        for name in ('semanage', 'restorecon'):
            (self.root / 'bin' / name).write_text('#!/bin/sh\n')
        (self.root / 'var/vmail').mkdir(parents=True, exist_ok=True)
        self.fake.calls.clear()
        self.mail().selinux_labels()
        labels = [call[1:] for call in self.fake.calls]
        self.assertIn(['fcontext', '-a', '-t', 'mail_spool_t', '/var/vmail(/.*)?'], labels)
        self.assertIn(['-R', '/var/vmail'], labels)
        self.assertIn(['fcontext', '-a', '-t', 'bin_t', '/etc/nito\\-mail/quota\\-warning\\.sh'], labels)
        (self.root / 'sys/fs/selinux/enforce').unlink()
        self.fake.calls.clear()
        self.mail().selinux_labels()
        self.assertEqual(self.fake.calls, [])

    def test_uninstall(self):
        for name in ('apt-get', 'dpkg-query', 'userdel'):
            (self.root / 'bin' / name).write_text('#!/bin/sh\n')
        (self.root / 'etc/os-release').write_text('ID=ubuntu\n')
        backup = self.root / 'etc/nito-mail/backup'
        backup.mkdir(parents=True)
        (backup / 'etc_postfix_main.cf').write_text('original main\n')
        (self.root / 'etc/postfix/main.cf').write_text('changed by Nito\n')
        (self.root / 'etc/nito-mail/state.json').write_text(json.dumps(self.record()))
        (self.root / 'etc/dovecot/conf.d/99-nito.conf').write_text('nito\n')
        (self.root / 'etc/dovecot/nito-users').write_text('users\n')
        (self.root / 'etc/postfix/nito').mkdir()
        (self.root / 'etc/postfix/nito/domains').write_text('example.org OK\n')
        (self.root / 'var/vmail/example.org/anna').mkdir(parents=True)
        installed = {'postfix', 'dovecot-core', 'dovecot-imapd', 'dovecot-lmtpd', 'opendkim'}
        taken = ['postfix', 'dovecot-core', 'dovecot-imapd', 'dovecot-lmtpd', 'dovecot-sieve', 'opendkim']

        def fake(arguments, data=None, timeout=20):
            name = os.path.basename(arguments[0])
            if name == 'dpkg-query':
                return (0, b'ii ', b'') if arguments[-1] in installed else (1, b'', b'')
            if name == 'apt-get' and arguments[1] == '-s':
                return 0, ''.join('Purg %s [1.0]\n' % item for item in taken).encode(), b''
            return self.fake(arguments, data, timeout)
        mail = self.mail(fake)
        mail.holder = lambda manager: None
        mail.manager_busy = lambda manager: False
        jobs = []
        mail.package_job = lambda manager, kind, arguments, holder=None: jobs.append((manager, arguments))
        before = {'managed': True, 'foreign': []}
        taken.append('mailutils')
        with self.assertRaises(Error) as refused:
            mail.mail_uninstall({'kind': 'uninstall', 'deleteMail': False}, before)
        self.assertEqual(refused.exception.detail, 'mailutils')
        self.assertTrue((self.root / 'etc/nito-mail/state.json').exists())
        taken.pop()
        mail.mail_uninstall({'kind': 'uninstall', 'deleteMail': False}, before)
        self.assertEqual((self.root / 'etc/postfix/main.cf').read_text(), 'original main\n')
        for name in ('etc/nito-mail', 'etc/dovecot/conf.d/99-nito.conf', 'etc/dovecot/nito-users', 'etc/postfix/nito'):
            self.assertFalse((self.root / name).exists(), name)
        self.assertTrue((self.root / 'var/vmail/example.org/anna').is_dir())
        self.assertEqual(len(jobs), 1)
        self.assertEqual(json.loads(jobs[0][1][-1])[-6:], ['purge', 'postfix', 'dovecot-core', 'dovecot-imapd', 'dovecot-lmtpd', 'opendkim'])
        self.assertEqual((self.root / 'run/nito-mail/task').read_text(), 'uninstall\n')
        mail.mail_uninstall({'kind': 'uninstall', 'deleteMail': True}, before)
        self.assertFalse((self.root / 'var/vmail').exists())
        for action in ({'kind': 'uninstall'}, {'kind': 'uninstall', 'deleteMail': 1}):
            with self.assertRaises(Error):
                mail.mail_uninstall(action, before)
        with self.assertRaises(Error):
            mail.mail_uninstall({'kind': 'uninstall', 'deleteMail': False}, {'managed': False, 'foreign': ['relayhost']})

    def test_root_alias_answer(self):
        mail = self.mail()
        mail.login = {'uid': 1000, 'user': 'admin1'}
        self.assertEqual(mail.root_recipient(), 'admin1')
        mail.login = {'uid': 0, 'user': 'root'}
        entries = [pwd.struct_passwd(('root', 'x', 0, 0, '', '/root', '/bin/bash')),
                   pwd.struct_passwd(('svc', 'x', 1001, 1001, '', '/srv', '/usr/sbin/nologin')),
                   pwd.struct_passwd(('beheer', 'x', 1002, 1002, '', '/home/beheer', '/bin/bash'))]
        original = pwd.getpwall
        pwd.getpwall = lambda: entries
        self.addCleanup(setattr, pwd, 'getpwall', original)
        self.assertEqual(mail.root_recipient(), 'beheer')
        entries.pop()
        self.assertEqual(mail.root_recipient(), '')
        (self.root / 'bin/debconf-set-selections').write_text('#!/bin/sh\n')
        answers = []

        def fake(arguments, data=None, timeout=20):
            if arguments[0].endswith('debconf-set-selections'):
                answers.append(data)
            return 0, b'', b''
        mail = self.mail(fake)
        calls = []
        original_call = subprocess.call
        subprocess.call = lambda command, **kwargs: calls.append(command) or 0
        self.addCleanup(setattr, subprocess, 'call', original_call)
        self.assertEqual(mail.install_job(json.dumps({'command': ['/usr/bin/apt-get', '-y', 'install', 'postfix'], 'root': 'beheer'})), 0)
        self.assertIn(b'postfix postfix/root_address string beheer\n', answers[-1])
        mail.install_job(json.dumps({'command': ['/usr/bin/apt-get', '-y', 'install', 'postfix'], 'root': 'x;rm'}))
        self.assertNotIn(b'root_address', answers[-1])
        mail.install_job(json.dumps(['/usr/bin/apt-get', '-y', 'install', 'postfix']))
        self.assertEqual(answers[-1], b'postfix postfix/main_mailer_type select Internet Site\n')
        calls.clear()
        dkim = ['/usr/bin/apt-get', '-y', 'install', 'opendkim']
        self.assertEqual(mail.install_job(json.dumps({'command': ['/usr/bin/apt-get', '-y', 'install', 'postfix'], 'root': '', 'extra': dkim})), 0)
        self.assertEqual(calls[-1], dkim)
        subprocess.call = lambda command, **kwargs: calls.append(command) or (100 if command == dkim else 0)
        self.assertEqual(mail.install_job(json.dumps({'command': ['/usr/bin/apt-get', '-y', 'install', 'postfix'], 'root': '', 'extra': dkim})), 0)
        subprocess.call = lambda command, **kwargs: calls.append(command) or (100 if command[-1] == 'postfix' else 0)
        calls.clear()
        self.assertEqual(mail.install_job(json.dumps({'command': ['/usr/bin/apt-get', '-y', 'install', 'postfix'], 'root': '', 'extra': dkim})), 1)
        self.assertNotIn(dkim, calls)
        jobs = []
        mail.package_job = lambda manager, kind, arguments, holder=None: jobs.append(json.loads(arguments[-1]))
        mail.manager = lambda: ('apt', '/usr/bin/apt-get')
        mail.waits = lambda manager, tool: False
        mail.holder = lambda manager: None
        mail.manager_busy = lambda manager: ''
        for name in ('postfix', 'dovecot', 'opendkim'):
            (self.root / 'bin' / name).unlink()
        before = mail.mail_state()
        self.assertEqual(before['dkimInstallable'], ['opendkim'])
        mail.mail_install({'kind': 'install'}, before)
        self.assertEqual(jobs[-1]['extra'][-1], 'opendkim')
        mail.mail_install({'kind': 'install'}, dict(before, dkimInstallable=[]))
        self.assertNotIn('extra', jobs[-1])
        mail.mail_install({'kind': 'install'}, dict(before, opendkim=True))
        self.assertNotIn('extra', jobs[-1])

    def test_certificates(self):
        import shutil as tools
        if not tools.which('openssl'):
            self.skipTest('openssl is missing')
        if os.path.lexists(self.root / 'bin/openssl'):
            (self.root / 'bin/openssl').unlink()
        (self.root / 'bin/openssl').symlink_to(tools.which('openssl'))
        folder = self.root / 'tmp-pem'
        folder.mkdir()

        def made(name, days=30):
            key, cert = folder / (name + '.key'), folder / (name + '.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', str(days),
                            '-subj', '/O=Fixture/CN=' + name, '-addext', 'subjectAltName=DNS:' + name, '-keyout', str(key), '-out', str(cert)],
                           check=True, capture_output=True)
            return cert.read_text(), key.read_text()
        live = self.root / 'etc/letsencrypt/live/mail.example.org'
        live.mkdir(parents=True)
        cert, key = made('mail.example.org')
        for part, text in (('cert.pem', cert), ('fullchain.pem', cert), ('privkey.pem', key)):
            (live / part).write_text(text)
        mail = self.mail(lambda arguments, data=None, timeout=20: _run(arguments, data, timeout))
        found = {item['id']: item for item in mail.certificates()}
        self.assertEqual(found['le:mail.example.org']['names'], ['mail.example.org'])
        self.assertEqual(found['le:mail.example.org']['issuer'], 'mail.example.org')
        self.assertRegex(found['le:mail.example.org']['expires'], r'^\d{4}-\d{2}-\d{2}$')
        entry = found['le:mail.example.org']
        self.assertEqual(datetime.datetime.fromtimestamp(entry['expiresAt'], datetime.timezone.utc).date().isoformat(), entry['expires'])
        self.assertEqual(found['self']['names'], [])
        own, own_key = made('mail.example.org')
        other, other_key = made('other.example.org')
        self.assertEqual(mail.checked_upload({'certificate': own, 'key': own_key}), (own.encode(), own_key.encode()))
        for upload in ({'certificate': own, 'key': other_key}, {'certificate': own.replace('A', 'B', 40), 'key': own_key}, {'certificate': own},
                       {'certificate': 'x', 'key': own_key}):
            with self.assertRaises(Error):
                mail.checked_upload(upload)
        mail.upload = (own.encode(), own_key.encode())
        self.assertEqual(mail.certificate_files({'certificate': 'own', 'hostname': 'mail.example.org'}),
                         ('/etc/nito-mail/tls/own-cert.pem', '/etc/nito-mail/tls/own-key.pem'))
        self.assertEqual(oct((self.root / 'etc/nito-mail/tls/own-key.pem').stat().st_mode & 0o777), '0o600')
        self.assertIn('own', [item['id'] for item in mail.certificates()])
        (self.root / 'bin/certbot').write_text('#!/bin/sh\n')
        jobs = []
        mail.package_job = lambda manager, kind, arguments, holder=None: jobs.append(arguments)
        mail.processes = lambda name: []
        asked = []
        mail.open_ports = lambda ports: asked.append(ports) or True
        with unittest.mock.patch('socket.socket.connect_ex', return_value=111):
            self.assertEqual(mail.mail_letsencrypt({'kind': 'letsencrypt', 'name': 'mail.example.org', 'email': ''}, {}), {})
        self.assertEqual(asked, [[80]])
        mail.open_ports = lambda ports: False
        with unittest.mock.patch('socket.socket.connect_ex', return_value=111):
            self.assertEqual(mail.mail_letsencrypt({'kind': 'letsencrypt', 'name': 'mail.example.org', 'email': ''}, {}), {'firewallWarning': True})
        command = json.loads(jobs[-1][-1])
        self.assertEqual(command[1:2] + command[-5:], ['certonly', '--cert-name', 'mail.example.org', '-d', 'mail.example.org', '--standalone'])
        self.assertIn('--register-unsafely-without-email', command)
        self.assertEqual((self.root / 'run/nito-mail/task').read_text(), 'letsencrypt mail.example.org\n')
        with unittest.mock.patch('socket.socket.connect_ex', return_value=0), self.assertRaises(Error):
            mail.mail_letsencrypt({'kind': 'letsencrypt', 'name': 'mail.example.org', 'email': ''}, {})
        for action in ({'kind': 'letsencrypt', 'name': 'localhost'}, {'kind': 'letsencrypt', 'name': 'mail.example.org', 'email': 'bad'},
                       {'kind': 'letsencrypt', 'name': 'mail.example.org', 'extra': 1}):
            with self.assertRaises(Error):
                mail.mail_letsencrypt(action, {})
        before = {'managed': True, 'certificates': mail.certificates()}
        (self.root / 'etc/nito-mail/state.json').write_text(json.dumps(self.record(certificate='le:mail.example.org')))
        with self.assertRaises(Error):
            mail.mail_removecertificate({'kind': 'removecertificate', 'name': 'mail.example.org'}, before)
        (self.root / 'etc/nito-mail/state.json').write_text(json.dumps(self.record()))
        (self.root / 'etc/nginx/sites-enabled').mkdir(parents=True)
        (self.root / 'etc/nginx/sites-enabled/web').write_text('ssl_certificate /etc/letsencrypt/live/mail.example.org/fullchain.pem;\n')
        with self.assertRaises(Error):
            mail.mail_removecertificate({'kind': 'removecertificate', 'name': 'mail.example.org'}, before)
        (self.root / 'etc/nginx/sites-enabled/web').unlink()
        removed = []
        mail.changed = lambda arguments, timeout=20: removed.append(arguments)
        mail.mail_removecertificate({'kind': 'removecertificate', 'name': 'mail.example.org'}, before)
        self.assertEqual(removed[-1][1:], ['delete', '--non-interactive', '--cert-name', 'mail.example.org'])
        before = {'managed': True, 'certificates': mail.certificates()}
        (self.root / 'etc/nito-mail/state.json').write_text(json.dumps(self.record(certificate='own')))
        with self.assertRaises(Error):
            mail.mail_removecertificate({'kind': 'removecertificate', 'own': True}, before)
        (self.root / 'etc/nito-mail/state.json').write_text(json.dumps(self.record()))
        for action in ({'kind': 'removecertificate', 'own': 1}, {'kind': 'removecertificate', 'own': True, 'name': 'x'}):
            with self.assertRaises(Error):
                mail.mail_removecertificate(action, before)
        mail.mail_removecertificate({'kind': 'removecertificate', 'own': True}, before)
        self.assertFalse((self.root / 'etc/nito-mail/tls/own-key.pem').exists() or (self.root / 'etc/nito-mail/tls/own-cert.pem').exists())
        self.assertNotIn('own', [item['id'] for item in mail.certificates()])

if __name__ == '__main__':
    unittest.main()
