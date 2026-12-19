import base64
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
import zlib

SRC = Path(__file__).resolve().parents[1] / 'src'
library = base64.b64encode(zlib.compress((SRC / 'server_system_remote.py').read_bytes() + b'\n' + (SRC / 'server_vpn_remote.py').read_bytes(), 9))
source = ("import base64,zlib\n_nito_entry=__name__\n__name__='nito_system'\n"
          "exec(compile(zlib.decompress(base64.b64decode(" + repr(library) + ")),'<nito-system>','exec'))\n"
          "__name__=_nito_entry\n" + (SRC / 'server_wireguard_remote.py').read_text())
wg = types.ModuleType('test_wireguard')
wg.__nito_source__ = source
exec(compile(source, '<nito>', 'exec'), wg.__dict__)

def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()

class TestWireGuard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for folder in ('etc/systemd/system', 'run/systemd/system'):
            (self.root / folder).mkdir(parents=True)
        self.system = wg.WireSystem({}, root=str(self.root), owner=os.getuid(), run=self.run_fake)
        self.system.tool = lambda name: name
        self.active = False
        self.live = {}
        self.calls = []
        self.system.routes = lambda peers: None
        self.assertLess(len(wg.source_code().encode()), 136 * 1024)
        self.assertFalse(self.inspect()['configured'])
        with patch.object(wg, 'trusted_program', return_value='/usr/bin/python3'):
            self.apply(kind='setup')

    def run_fake(self, args, data=None, timeout=20):
        self.calls.append(args)
        if args[:2] == ['wg', 'genkey']:
            return 0, key(9).encode(), b''
        if args[:2] == ['wg', 'pubkey']:
            return 0, key(8).encode(), b''
        if args[:2] == ['systemctl', 'show']:
            return 4, b'not-found', b''
        if args[:2] == ['systemctl', 'is-active']:
            return int(not self.active), b'', b''
        if args[:2] == ['systemctl', 'start']:
            self.active = True
        if args[:2] == ['systemctl', 'disable']:
            self.active = False
        if args[:2] == ['wg', 'show']:
            if args[3] == 'public-key':
                return 0, key(8).encode(), b''
            return 0, '\n'.join('%s %d %d' % (k, r, t) for k,(r,t) in self.live.items()).encode(), b''
        if args[:2] == ['wg', 'set']:
            if args[5] == 'remove':
                self.live.pop(args[4])
            else:
                self.live[args[4]] = (0, 0)
        return 0, b'', b''

    def inspect(self):
        return self.system.handle(dict(topic='wireguard', op='inspect'))

    def apply(self, **action):
        return self.system.handle(dict(topic='wireguard', op='apply', snapshot=self.inspect()['snapshot'], action=action))

    def test_setup(self):
        self.assertEqual(os.stat(self.root / wg.WG_DIR / 'server.key').st_mode & 0o777, 0o600)
        self.assertNotIn(key(9), json.dumps(self.inspect()))
        self.assertNotIn(key(9), str(self.calls))
        self.assertEqual((self.root / wg.WG_DIR / 'service.py').read_text(), source)
        self.assertTrue(self.apply(kind='on')['active'])
        self.assertFalse(self.apply(kind='off')['active'])
        with self.assertRaises(wg.Error):
            self.apply(kind='setup')

    def test_quota(self):
        self.apply(kind='on')
        self.apply(kind='add', key=key(1), name='Jan', full=True, limit=1)
        self.apply(kind='add', key=key(2), name='Els', full=False, limit=0)
        self.live[key(1)] = 700000000, 373741824
        self.live[key(2)] = 9000000000, 0
        self.system.sample()
        self.assertEqual(set(self.live), {key(2)})
        self.assertTrue(self.inspect()['peers'][0]['blocked'])
        self.assertFalse(self.inspect()['peers'][1]['blocked'])
        self.apply(kind='limit', previous=key(1), limit=2)
        self.assertIn(key(1), self.live)
        self.live[key(1)] = 12, 31
        state = self.apply(kind='rotate', previous=key(1), key=key(3))
        self.assertNotIn(key(1), self.live)
        self.assertEqual(self.live[key(3)], (0, 0))
        self.assertEqual(state['peers'][0]['rx'], 700000012)
        self.assertEqual(state['peers'][0]['tx'], 373741855)
        self.assertEqual(state['peers'][0]['ip'], '10.77.0.2')
        self.apply(kind='limit', previous=key(3), limit=1)
        self.assertNotIn(key(3), self.live)
        with patch.object(wg, 'month', return_value='2099-01'):
            self.system.sample()
            self.assertIn(key(3), self.live)
            self.assertEqual(self.inspect()['peers'][0]['rx'], 0)
            self.live[key(2)] = 9000000020, 10
            self.system.sample()
            self.assertEqual(self.inspect()['peers'][1]['rx'], 20)
            self.apply(kind='remove', previous=key(2))
            self.assertEqual(set(self.live), {key(3)})

    def test_refusals(self):
        before = self.inspect()
        self.apply(kind='add', name='Ann', full=False, key=key(1), limit=0)
        with self.assertRaises(wg.Error):
            self.system.handle(dict(op='apply', topic='wireguard', snapshot=before['snapshot'],
                                    action=dict(kind='remove', previous=key(1))))
        for bad in [dict(name='ann'),dict(name='../a'),dict(limit=True),dict(limit=-1),dict(full=1),
                    dict(key=key(0)),dict(key=key(8)),dict(key=key(1)),dict(key='invalid')]:
            action=dict(kind='add',name='Bob',full=False,key=key(2),limit=1)
            action.update(bad)
            with self.assertRaises(wg.Error):
                self.apply(**action)
        self.assertEqual(len(self.inspect()['peers']), 1)
        self.assertFalse(self.apply(kind='remove', previous=key(1))['peers'])

    def test_packages(self):
        for family in ['apt','dnf','yum','zypper','pacman','microdnf']:
            self.system.manager=lambda: (family, '/tool')
            cmd = self.system.packages()[1]
            self.assertIn('wireguard-tools', cmd)
            self.assertIn('nftables', cmd)
        self.system.manager = lambda: ('emerge', '/usr/bin/emerge')
        self.assertEqual(self.system.packages(), ('emerge', ['/usr/bin/emerge', '--ask=n', '--quiet-build=y', '--color=n', '--nospinner', '--noreplace',
                                                             'net-vpn/wireguard-tools', 'net-firewall/nftables', 'sys-apps/iproute2']))
        self.assertEqual(self.system.packages(True)[1][-1], 'net-dns/dnsmasq')
        for family in ('apk', 'xbps'):
            self.system.manager = lambda: (family, '/tool')
            with self.assertRaises(wg.Error):
                self.system.packages()

    def test_reset(self):
        self.apply(kind='add', name='Ann', full=False, key=key(1), limit=0)
        self.active=True
        self.live[key(1)] = 10, 90
        self.system.sample()
        self.live[key(1)] = 5, 6
        self.system.sample()
        self.system.sample()
        self.assertEqual(self.inspect()['peers'][0]['tx'],96)
        self.assertEqual(self.inspect()['peers'][0]['rx'],15)

    def test_install_log(self):
        job = Path(self.system.job_folder(True))
        (job / 'kind').write_text('package')
        (job / 'log').write_text('Installation complete')
        (job / 'exit').write_text('0')
        result = self.system.handle(dict(topic='wireguard', op='inspect', watchInstall=True))
        self.assertEqual(result['job']['log'], 'Installation complete')
        self.assertFalse(result['job']['running'])
        self.assertNotIn('job', self.inspect())
        (job / 'kind').write_text('security')
        self.assertNotIn('job', self.system.handle(dict(topic='wireguard', op='inspect', watchInstall=True)))

    def test_dns_packages(self):
        for manager in ('apt', 'dnf', 'microdnf', 'pacman', 'yum', 'zypper'):
            self.system.manager = lambda: (manager, '/tool')
            cmd = self.system.packages(True)[1]
            self.assertEqual(cmd[-1], 'dnsmasq-base' if manager == 'apt' else 'dnsmasq')
            self.assertNotIn('wireguard-tools', cmd)

    def test_dns(self):
        self.system.tool = lambda name: '/usr/sbin/' + name if name in ('dnsmasq','nft') else name
        self.apply(kind='on')
        self.apply(kind='add', key=key(1), name='Ann', limit=12, full=True)
        old = self.system.read()
        resolv = self.root / 'etc/resolv.conf'
        resolv.write_text('nameserver 127.0.0.53\n')
        with patch.object(wg.time, 'sleep'):
            self.assertTrue(self.apply(kind='dnson')['dnsActive'])
        unit = Path(self.system.dns_unit()).read_text()
        self.assertIn('--resolv-file=/etc/resolv.conf', unit)
        self.assertIn('--bind-interfaces --listen-address=10.77.0.1', unit)
        self.assertIn('iifname != "nito-wg0"', unit)
        self.assertIn('DynamicUser=yes', unit)
        self.assertNotIn('--no-poll', unit)
        self.assertNotIn('127.0.0.53', unit)
        self.assertEqual(resolv.read_text(), 'nameserver 127.0.0.53\n')
        self.assertEqual(self.system.read(), old)
        resolv.write_text('nameserver 10.77.0.1\n')
        with self.assertRaises(wg.Error):
            self.apply(kind='dnson')
        self.apply(kind='dnsoff')
        self.assertIn(['systemctl', 'disable', '--now', wg.WG_DNS], self.calls)
        self.assertNotIn(['systemctl', 'disable', '--now', wg.WG_UNIT], self.calls)

    def test_foreign_dns(self):
        self.active = True
        self.system.tool = lambda name: '/usr/sbin/' + name if name in ('nft','dnsmasq') else name
        path = Path(self.system.dns_unit())
        path.write_text('foreign service')
        with self.assertRaises(wg.Error):
            self.apply(kind='dnson')
        self.assertEqual(path.read_text(), 'foreign service')
        self.assertNotIn(['systemctl','start',wg.WG_DNS], self.calls)

    def test_dns_view(self):
        self.apply(kind='on')
        self.apply(kind='add', key=key(1), name='Jan', full=True, limit=1)
        self.calls.clear()
        request = dict(topic='wireguard', op='inspect', dnsOnly=True)
        result = self.system.handle(request)
        self.assertTrue(result['active'] and result['dnsInstalled'])
        self.assertFalse(result['peers'])
        self.assertNotIn(key(1), json.dumps(result))
        self.assertFalse(any(args[0] == 'wg' for args in self.calls))
        self.assertNotEqual(result['snapshot'], self.inspect()['snapshot'])
        for action in ({'kind': 'off'}, {'kind': 'remove', 'previous': key(1)}):
            with self.assertRaises(wg.Error):
                self.system.handle(dict(request, op='apply', snapshot=result['snapshot'], action=action))
        self.assertTrue(self.active)
        self.assertEqual(self.inspect()['peers'][0]['key'], key(1))
        self.system.tool = lambda name: '/usr/sbin/' + name if name in ('dnsmasq', 'nft') else name
        config = self.root / 'etc/resolv.conf'
        config.write_text('nameserver 127.0.0.53\n')
        with patch.object(wg.time, 'sleep'):
            enabled = self.system.handle(dict(request, op='apply', snapshot=result['snapshot'], action={'kind': 'dnson'}))
        self.assertTrue(enabled['dnsActive'])
        self.assertFalse(enabled['peers'])
        self.system.handle(dict(request, op='apply', snapshot=enabled['snapshot'], action={'kind': 'dnsoff'}))
        self.assertIn(['systemctl', 'disable', '--now', wg.WG_DNS], self.calls)
        self.assertEqual(config.read_text(), 'nameserver 127.0.0.53\n')

    def test_handshakes(self):
        self.apply(kind='on')
        self.apply(kind='add', key=key(1), name='Jan', full=True, limit=1)
        self.apply(kind='add', key=key(2), name='Jo', full=False, limit=0)
        state = self.inspect()
        original = self.system.read()
        wanted = ['wg', 'show', wg.WG_DEV, 'latest-handshakes']
        self.assertIn(wanted, self.calls)
        def fake(args, data=None, timeout=20):
            if args == wanted:
                return 0, ('%s 1796411223\n%s invalid\n%s 1444444444\n' % (key(1), key(2), key(3))).encode(), b''
            return self.run_fake(args, data, timeout)
        self.system.run = fake
        result = self.inspect()
        self.assertEqual([p['handshake'] for p in result['peers']], [1796411223, 0])
        self.assertEqual(result['snapshot'], state['snapshot'])
        self.assertNotIn(key(3), json.dumps(result))
        self.assertNotIn('ufwDevice', result)
        self.assertEqual(self.system.read(), original)
        with self.assertRaises(wg.Error):
            self.apply(kind='ufw')
        self.assertFalse(any(args[0] == 'ufw' for args in self.calls))
        self.active = False
        self.assertTrue(all(not p['handshake'] for p in self.inspect()['peers']))

    def test_forward_set(self):
        del self.system.routes
        peers=[dict(ip='10.77.0.2',limit=0,full=True),dict(ip='10.77.0.3',limit=0,full=False),
               dict(ip='10.77.0.4',limit=1,rx=1<<30,tx=0,full=True)]
        with patch('builtins.open', unittest.mock.mock_open(read_data='0\n')) as opened, patch.object(self.system,'wg_run') as run:
            self.system.routes(peers)
            opened().write.assert_called_once_with('1\n')
            run.assert_called_once_with('nft','-f','-', data=b'flush set inet nito_wg0 internet\nadd element inet nito_wg0 internet { 10.77.0.2 }\n')

    def test_stale_cleanup(self):
        answers = {}
        def text(args, timeout=20):
            self.calls.append(args)
            return answers.get(args[1] if args[0] == 'ip' else 'nft', (1, '', ''))
        deleted = []
        with patch.object(self.system, 'text', side_effect=text), \
                patch.object(self.system, 'wg_run', side_effect=lambda *a, **k: deleted.append(a) or b''):
            self.system.clear_stale()
            self.assertEqual(deleted, [])
            answers['-j'] = (0, json.dumps([dict(ifname=wg.WG_DEV, linkinfo=dict(info_kind='wireguard'))]), '')
            answers['nft'] = (0, 'table inet nito_wg0 {}', '')
            self.system.clear_stale()
            self.assertEqual(deleted, [('ip', 'link', 'delete', 'dev', wg.WG_DEV, 'type', 'wireguard'),
                                       ('nft', 'delete', 'table', 'inet', wg.WG_TABLE)])
            answers['-j'] = (0, json.dumps([dict(ifname=wg.WG_DEV, linkinfo=dict(info_kind='dummy'))]), '')
            with self.assertRaises(wg.Error):
                self.system.clear_stale()

    def test_restore_forwarding(self):
        proc = self.root / 'proc/sys/net/ipv4'
        proc.mkdir(parents=True)
        switch, marker = proc / 'ip_forward', self.root / wg.WG_FORWARD
        links = []
        with patch.object(self.system, 'wg_run', side_effect=lambda *a, **k: json.dumps(links).encode()):
            switch.write_text('0\n')
            self.system.routes = types.MethodType(wg.WireSystem.routes, self.system)
            self.system.routes([dict(ip='10.77.0.2', limit=0, full=True)])
            self.assertEqual((switch.read_text(), marker.read_text()), ('1\n', '0\n'))
            self.system.restore_forwarding()
            self.assertEqual(switch.read_text(), '0\n')
            self.assertFalse(marker.exists())
            switch.write_text('1\n')
            self.system.routes([dict(ip='10.77.0.2', limit=0, full=True)])
            self.assertFalse(marker.exists())
            self.system.restore_forwarding()
            self.assertEqual(switch.read_text(), '1\n')
            for other in ([dict(ifname='docker0', linkinfo=dict(info_kind='bridge'))], [dict(ifname='wg1', linkinfo=dict(info_kind='wireguard'))]):
                links[:] = other
                marker.write_text('0\n')
                self.system.restore_forwarding()
                self.assertEqual(switch.read_text(), '1\n')
                self.assertFalse(marker.exists())
            links[:] = [dict(ifname='eth0', linkinfo={}), dict(ifname=wg.WG_DEV, linkinfo=dict(info_kind='wireguard'))]
            (self.root / 'run/nito-s2s-forward.json').write_text('{"eth1": {"previous": "0", "groups": ["a"]}}')
            marker.write_text('0\n')
            self.system.restore_forwarding()
            self.assertEqual(switch.read_text(), '1\n')
            (self.root / 'run/nito-s2s-forward.json').unlink()
            marker.write_text('0\n')
            self.system.restore_forwarding()
            self.assertEqual(switch.read_text(), '0\n')

    def test_restore_forwarding6(self):
        conf = self.root / 'proc/sys/net/ipv6/conf'
        marker = self.root / wg.WG_FORWARD6
        links = []
        def prepare(force):
            for name in ['all', 'default', 'eth0', wg.WG_DEV]:
                (conf / name).mkdir(parents=True, exist_ok=True)
                (conf / name / 'forwarding').write_text('0\n')
                (conf / name / 'accept_ra').write_text('1\n')
                if force and name not in ('all', 'default'):
                    (conf / name / 'force_forwarding').write_text('0\n')
                elif (conf / name / 'force_forwarding').exists():
                    (conf / name / 'force_forwarding').unlink()
        def read(name):
            return (conf / name).read_text().strip()
        self.system.routes = types.MethodType(wg.WireSystem.routes, self.system)
        self.system.ipv6 = True
        self.system.uplinks6 = lambda: ['eth0']
        peers = [dict(ip='10.77.0.2', limit=0, full=True, family='6')]
        with patch.object(self.system, 'wg_run', side_effect=lambda *a, **k: json.dumps(links).encode() if a[0] == 'ip' else b''):
            prepare(False)
            self.system.routes(peers)
            self.assertEqual((read('all/forwarding'), read('eth0/accept_ra')), ('1', '2'))
            self.assertEqual(json.loads(marker.read_text()), {'all/forwarding': ['0', '1'], 'eth0/accept_ra': ['1', '2']})
            self.system.routes(peers)
            self.assertEqual(json.loads(marker.read_text()), {'all/forwarding': ['0', '1'], 'eth0/accept_ra': ['1', '2']})
            self.system.restore_forwarding()
            self.assertEqual((read('all/forwarding'), read('eth0/accept_ra')), ('0', '1'))
            self.assertFalse(marker.exists())
            self.system.routes(peers)
            links[:] = [dict(ifname='docker0', linkinfo=dict(info_kind='bridge'))]
            self.system.restore_forwarding()
            self.assertEqual((read('all/forwarding'), read('eth0/accept_ra'), marker.exists()), ('1', '2', False))
            links[:] = []
            prepare(False)
            self.system.routes(peers)
            (conf / 'eth0/accept_ra').write_text('0\n')
            self.system.restore_forwarding()
            self.assertEqual((read('all/forwarding'), read('eth0/accept_ra')), ('0', '0'))
            prepare(True)
            self.system.routes(peers)
            self.assertEqual((read('all/forwarding'), read('eth0/force_forwarding')), ('0', '1'))
            self.assertEqual(set(json.loads(marker.read_text())), {'eth0/force_forwarding', wg.WG_DEV + '/force_forwarding'})
            self.system.restore_forwarding()
            self.assertEqual(read('eth0/force_forwarding'), '0')
            self.assertFalse(marker.exists())
            (conf / 'all/forwarding').write_text('1\n')
            self.system.routes(peers)
            self.assertFalse(marker.exists())

    def test_service_update(self):
        script = self.root / wg.WG_DIR / 'service.py'
        script.write_bytes(b'older')
        os.chmod(script, 0o600)
        with patch.object(wg, 'known_service', return_value=False):
            self.assertTrue(self.apply(kind='on')['active'])
        self.assertEqual(script.read_bytes(), b'older')
        self.apply(kind='off')
        with patch.object(wg, 'known_service', side_effect=lambda old, new: old == b'older'):
            self.assertTrue(self.apply(kind='on')['active'])
        self.assertEqual(script.read_text(), source)

    def test_families(self):
        with self.assertRaises(wg.Error):
            self.apply(kind='add', key=key(1), full=True, family='46', limit=5, name='test')
        data = dict(self.system.read(), ipv6=True)
        self.system.save(data)
        self.system.uplinks6 = lambda: ['eth0']
        self.apply(kind='on')
        self.apply(kind='add', key=key(1), full=True, family='46', limit=5, name='test')
        self.assertEqual(self.inspect()['peers'][0]['ip6'], 'fd77:6e69:746f::2')
        self.assertEqual(self.calls[-2][-1] if self.calls[-2][:2] == ['wg', 'set'] else
                         next(c[-1] for c in self.calls if c[:2] == ['wg', 'set']), '10.77.0.2/32,fd77:6e69:746f::2/128')
        self.live[key(1)] = 125, 700
        before = self.apply(kind='rotate', previous=key(1), key=key(2), family='6')['peers'][0]
        self.assertEqual((before['rx'], before['tx'], before['limit']), (125, 700, 5))
        self.assertEqual([c[-1] for c in self.calls if c[:2] == ['wg', 'set']][-1], 'fd77:6e69:746f::2/128')
        self.assertNotIn(key(1), self.live)
        self.system.uplinks6 = lambda: []
        with self.assertRaises(wg.Error):
            self.apply(kind='rotate', previous=key(2), key=key(3), family='46')
        self.assertIn(key(2), self.live)
        self.assertEqual(self.inspect()['peers'][0]['key'], key(2))
        self.apply(kind='rotate', previous=key(2), key=key(3), family='4')
        self.assertNotIn('ip6', self.inspect()['peers'][0])
        for family in ['64', None, '46,::/0', True]:
            with self.assertRaises(wg.Error):
                self.apply(kind='rotate', previous=key(3), key=key(4), family=family)

    def test_forwarding6(self):
        root = self.root / 'proc/sys/net/ipv6/conf'
        for name in ['all', 'default', 'eth0', wg.WG_DEV, 'eth1']:
            (root / name).mkdir(parents=True)
            (root / name / 'forwarding').write_text('0')
            (root / name / 'accept_ra').write_text('0' if name == 'eth1' else '1')
            (root / name / 'force_forwarding').write_text('0')
        devices = ['eth0', wg.WG_DEV]
        with self.assertRaises(wg.Error):
            wg.vpn_forward6(str(root), ['../all'])
        wg.vpn_forward6(str(root), devices)
        self.assertEqual((root / 'all/forwarding').read_text(), '0')
        self.assertEqual((root / 'eth0/force_forwarding').read_text().strip(), '1')
        self.assertEqual((root / 'eth1/force_forwarding').read_text(), '0')
        (root / 'eth0/force_forwarding').unlink()
        wg.vpn_forward6(str(root), devices)
        self.assertEqual((root / 'all/forwarding').read_text().strip(), '1')
        self.assertEqual((root / 'eth0/accept_ra').read_text().strip(), '2')
        self.assertEqual((root / 'eth1/accept_ra').read_text(), '0')
        self.assertEqual((root / wg.WG_DEV / 'accept_ra').read_text(), '1')

    def test_upgrade_identity(self):
        original = source.encode()
        self.assertTrue(wg.known_service(original, original))
        self.assertFalse(wg.known_service(b'unknown\n' + original, original))
        self.assertFalse(wg.known_service(original + b'altered', original))
        self.assertFalse(wg.known_service(original.replace(b'base64.b64decode', b'base64xb64decode', 1), original))
        combined = (SRC / 'server_system_remote.py').read_bytes() + b'\n' + (SRC / 'server_vpn_remote.py').read_bytes()
        recompressed = original.replace(library, base64.b64encode(zlib.compress(combined, 1)))
        self.assertTrue(wg.known_service(recompressed, original))
        changed = original.replace(library, base64.b64encode(zlib.compress(b'unknown')))
        self.assertFalse(wg.known_service(changed, original))

    def test_enable6(self):
        (self.root / 'proc/sys/net/ipv6/conf').mkdir(parents=True)
        self.apply(kind='add', key=key(1), name='Jan', full=True, limit=1)
        old = self.system.read()
        script = self.root / wg.WG_DIR / 'service.py'
        unit = self.system.unit()
        failures = []
        def run(tool, *args, **kwargs):
            if tool == 'ip':
                return b'[]'
            if args[0] == 'show' and 'FragmentPath' in args[1]:
                return unit.encode()
            if args[0] == 'start' and failures:
                failures.pop()
                raise wg.Error('failure')
            return b''
        with patch.object(wg, 'trusted_program', return_value='/usr/bin/python3'), patch.object(self.system, 'wg_run', side_effect=run):
            self.active = True
            script.write_bytes(b'unknown')
            with self.assertRaises(wg.Error):
                self.apply(kind='ipv6')
            self.assertEqual(script.read_bytes(), b'unknown')
            script.write_text(source)
            failures.append(True)
            with self.assertRaises(wg.Error):
                self.apply(kind='ipv6')
            self.assertFalse(failures)
            self.assertEqual(old, self.system.read())
            self.active = False
            state = self.apply(kind='ipv6')
            self.assertTrue(state['ipv6'])
            self.assertFalse(state['active'])
            self.assertEqual(dict(old, ipv6=True), self.system.read())
            with self.assertRaises(wg.Error):
                self.apply(kind='ipv6')

    def test_permissions(self):
        os.chmod(self.root / wg.WG_DIR, 0o755)
        with self.assertRaises(wg.Error):
            self.inspect()

if __name__ == '__main__':
    unittest.main()
