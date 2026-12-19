import base64
from copy import deepcopy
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
          "__name__=_nito_entry\n" + (SRC / 'server_site_remote.py').read_text())
wg = types.ModuleType('test_site')
wg.__nito_source__ = source
exec(compile(source, '<nito>', 'exec'), wg.__dict__)

GID, LOCAL = 'a' * 32, '1' * 32

def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()

def site(n):
    return dict(id=str(n) * 32, address='10.80.0.' + str(n), lan='192.168.%d.0/24' % n,
                hub=n == 1, listen=n == 1, host='hub.example' if n == 1 else '', port=51821, key=key(n),
                access='devices', devices=['192.168.%d.12' % n], nat=True)

def plan():
    return dict(id=GID, mesh=False, subnet='10.80.0.0/24', sites=[site(1), site(2), site(3)])

class Server:
    def __init__(self, path):
        self.home = Path(path)
        for folder in ('etc/systemd/system', 'run/systemd/system', 'etc/nito-wireguard', 'proc/sys/net/ipv4/conf/eth0'):
            (self.home / folder).mkdir(mode=0o700, parents=True)
        self.system = wg.SiteSystem({'client': '203.0.113.101'}, path, self.run, lambda p: p, owner=os.getuid())
        self.wall = None
        self.system.tool = lambda name: name if name not in ('ufw', 'firewall-cmd') or self.wall else None
        self.system.select(GID)
        self.ufw = []
        self.fwd = {layer: dict(ports=set(), interfaces={}, ingress=set(), zones={'public', 'trusted'}, policies=set())
                    for layer in ('runtime', 'permanent')}
        self.fwd['permanent']['services'] = {'ssh'}
        self.live = self.enabled = False
        self.interfaces, self.tables, self.listen, self.routes = {}, {}, {}, []
        self.calls = []
        self.endpoints = b''
        self.fail_once = None
        self.reloads = 0
        self.net = self.home / 'proc/sys/net/ipv4'
        self.forward = self.net / 'conf/eth0/forwarding'
        self.global_switch = self.net / 'ip_forward'
        self.forward.write_text('0\n')
        self.global_switch.write_text('0\n')
        self.user_file = self.home / 'etc/nito-wireguard/state.json'
        self.user_file.write_bytes(b'users')
        self.user_unit = self.home / 'etc/systemd/system/nito-wireguard.service'
        self.user_unit.write_bytes(b'wg')

    def request(self, kind, op='inspect', snapshot=None, data=None):
        action = dict(kind=kind, group=GID, site=LOCAL, key='' if kind == 'prepare' else key(1))
        if kind == 'activate':
            action['plan'] = plan() if data is None else data
        return self.system.handle(dict(op=op, topic='site', action=action, snapshot=snapshot))

    def apply(self, kind, data=None):
        state = self.request(kind, data=data)
        return self.request(kind, 'apply', state['snapshot'], data)

    def users(self, on):
        if on:
            self.interfaces['nito-wg0'] = ''
            self.tables['nito_wg0'] = b'users only'
            self.listen['nito-wg0'] = 51820
            self.routes.append(dict(dev='nito-wg0', dst='10.77.0.0/24'))
            self.global_switch.write_text('1\n')
            self.forward.write_text('1\n')
        else:
            del self.interfaces['nito-wg0'], self.tables['nito_wg0'], self.listen['nito-wg0']
            self.routes = [r for r in self.routes if r['dev'] != 'nito-wg0']

    def run(self, cmd, data=None, timeout=20):
        self.calls.append(cmd)
        if self.fail_once and cmd[:len(self.fail_once)] == self.fail_once:
            self.fail_once = None
            return 1, b'', b'failure'
        name, op, *args = cmd
        sys = self.system
        ok, bad = (0, b'', b''), (1, b'', b'')
        out = b''
        if name == 'systemctl':
            if op != 'daemon-reload':
                assert args[-1] == sys.unit
            if op == 'is-enabled':
                return ok if self.enabled else bad
            if op == 'is-active':
                return ok if self.live else bad
            if op == 'show':
                out = sys.service.encode() if 'FragmentPath' in args[0] else b''
            if op == 'enable':
                self.enabled = True
            if op == 'disable':
                self.enabled = False
            if op == 'start' and not self.live:
                sys.up()
                self.live = True
            if op == 'stop' and self.live:
                sys.down()
                self.live = False
        elif name == 'wg':
            if op == 'genkey':
                out = key(99).encode()
            elif op == 'pubkey':
                assert data.strip() == key(99).encode()
                out = key(1).encode()
            elif op == 'show':
                if args == ['all', 'endpoints']:
                    return 0, self.endpoints, b''
                assert args == ['all', 'listen-port']
                out = ''.join('%s\t%d\n' % row for row in self.listen.items()).encode()
            elif op == 'setconf':
                assert args == [sys.dev, '/dev/stdin']
                self.wg_text = data.decode()
                self.listen[sys.dev] = int(self.wg_text.split('ListenPort = ')[1].splitlines()[0])
            else:
                raise AssertionError(cmd)
        elif name == 'ip':
            if op == '-j':
                if 'link' in args:
                    out = wg.encoded([dict(ifname=k, ifalias=v) for k, v in self.interfaces.items()])
                elif 'route' in args:
                    out = wg.encoded(self.routes + [dict(dev='eth0', dst='default'), dict(dev='eth0', dst='192.168.1.0/24')])
                elif 'address' in args:
                    out = wg.encoded([dict(ifname='eth0', addr_info=[dict(family='inet', local='192.168.1.2', prefixlen=24)])])
                else:
                    raise AssertionError(cmd)
            elif op == 'link':
                assert args[1:3] == ['dev', sys.dev]
                if args[0] == 'add':
                    assert sys.dev not in self.interfaces
                    self.interfaces[sys.dev] = ''
                    (self.net / 'conf' / sys.dev).mkdir(exist_ok=True)
                if 'alias' in args:
                    self.interfaces[sys.dev] = args[-1]
                if args[0] == 'delete':
                    del self.interfaces[sys.dev]
                    self.listen.pop(sys.dev, None)
                    self.routes = [r for r in self.routes if r['dev'] != sys.dev]
            elif op == '-batch':
                for line in data.decode().splitlines():
                    words = line.split()
                    assert words[0:2] == ['route', 'add'] and words[3:5] == ['dev', sys.dev]
                    self.routes.append(dict(dst=words[2], dev=sys.dev))
            elif op == 'address':
                assert args[-1] == sys.dev
            else:
                raise AssertionError(cmd)
        elif name == 'nft':
            if op == 'list':
                if args == ['tables']:
                    out = ''.join('table inet %s\n' % k for k in self.tables).encode()
                else:
                    out = self.tables[args[-1]]
            elif op in ('-c', '-f'):
                assert data.startswith(('create table inet ' + sys.table + ' {').encode())
                assert b'flush' not in data and b'nito_wg0' not in data and b'0.0.0.0/0' not in data
                if op == '-f':
                    assert sys.table not in self.tables
                    self.tables[sys.table] = data
            elif op == 'delete':
                assert args == ['table', 'inet', sys.table]
                del self.tables[sys.table]
            else:
                raise AssertionError(cmd)
        elif name == 'ufw':
            words = cmd[1:]
            if self.wall != 'ufw':
                return (0, b'Status: inactive\n', b'') if words == ['status'] else bad
            if words == ['status']:
                return 0, b'Status: active\n', b''
            if words == ['show', 'added']:
                return 0, ('Added user rules (see ufw status for running firewall):\n'
                           + ''.join('ufw ' + rule + '\n' for rule in self.ufw)).encode(), b''
            if words[:2] == ['route', 'delete'] or words[:1] == ['delete']:
                rule = ' '.join(['route'] + words[2:] if words[0] == 'route' else words[1:])
                assert rule in self.ufw, rule
                self.ufw.remove(rule)
            else:
                rule = ' '.join(words)
                assert rule.startswith(('allow ', 'route allow in on ')) and rule not in self.ufw, rule
                self.ufw.append(rule)
        elif name == 'firewall-cmd':
            words = cmd[1:]
            if self.wall != 'firewalld':
                return bad
            layer = self.fwd['permanent' if '--permanent' in words else 'runtime']
            words = [w for w in words if w != '--permanent']
            option = dict(w[2:].split('=', 1) for w in words if '=' in w)
            flags = [w[2:] for w in words if '=' not in w]
            if flags == ['state']:
                return ok
            if flags == ['reload']:
                for item in ('zones', 'policies', 'ports', 'ingress'):
                    self.fwd['runtime'][item] = set(self.fwd['permanent'][item])
                self.fwd['runtime']['interfaces'] = dict(self.fwd['permanent']['interfaces'])
                self.reloads += 1
                return ok
            if flags == ['get-active-zones']:
                return 0, b'public\n  interfaces: eth0\n', b''
            if flags == ['get-default-zone']:
                return 0, b'public\n', b''
            if flags == ['get-policies']:
                return 0, ' '.join(sorted(layer['policies'])).encode(), b''
            if flags == ['get-zones']:
                return 0, ' '.join(sorted(layer['zones'])).encode(), b''
            if flags in (['list-services'], ['list-ports'], ['list-rich-rules']):
                return 0, ' '.join(sorted(layer.get('services', ())) if flags == ['list-services'] else ()).encode(), b''
            if 'get-zone-of-interface' in option:
                zone = layer['interfaces'].get(option['get-zone-of-interface'], 'public' if option['get-zone-of-interface'] == 'eth0' else None)
                return (0, zone.encode() + b'\n', b'') if zone else (2, b'no zone\n', b'')
            if 'new-zone' in option:
                layer['zones'].add(option['new-zone']); return ok
            if 'new-policy' in option:
                if option['new-policy'] in layer['zones']:
                    return 1, b'', b'NAME_CONFLICT'
                layer['policies'].add(option['new-policy']); return ok
            if 'set-target' in option or 'add-egress-zone' in option:
                return ok
            if 'zone' in option and option['zone'] not in layer['zones'] or 'policy' in option and option['policy'] not in layer['policies']:
                return 1, b'', b'INVALID_ZONE'
            port = (option.get('zone'), option.get('add-port') or option.get('remove-port') or option.get('query-port'))
            if 'query-port' in option:
                return ok if port in layer['ports'] else bad
            if 'add-port' in option:
                layer['ports'].add(port)
            elif 'remove-port' in option:
                layer['ports'].discard(port)
            elif 'change-interface' in option:
                layer['interfaces'][option['change-interface']] = option['zone']
            elif 'remove-interface' in option:
                assert layer['interfaces'].pop(option['remove-interface']) == option['zone']
            elif 'query-ingress-zone' in option:
                return ok if option['query-ingress-zone'] in layer['ingress'] else bad
            elif 'add-ingress-zone' in option:
                layer['ingress'].add(option['add-ingress-zone'])
            elif 'remove-ingress-zone' in option:
                layer['ingress'].discard(option['remove-ingress-zone'])
            else:
                raise AssertionError(cmd)
        else:
            raise AssertionError(cmd)
        return 0, out, b''

class SiteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.host = Server(directory.name)
        self.sys = self.host.system
        self.key = self.host.apply('prepare')

    def test_offers_only_missing_site_packages(self):
        self.sys.manager_busy = lambda manager: False
        self.sys.holder = lambda manager: None
        jobs = []
        self.sys.package_job = lambda *args: jobs.append(args)
        request = dict(topic='site', op='inspect')
        self.assertFalse(self.sys.handle(request)['missing'])
        for manager in ('apt', 'dnf', 'yum', 'microdnf', 'zypper', 'pacman'):
            self.sys.manager = lambda: (manager, '/bin/manager')
            missing = {'wg'}
            self.sys.tool = lambda name: None if name in missing else name
            result = self.sys.handle(request)
            self.assertEqual(result['packages'], ['wireguard-tools'])
            apply = dict(request, op='apply', snapshot=result['snapshot'], action=dict(kind='install'))
            self.sys.handle(apply)
            self.assertEqual(jobs[-1][:2], (manager, 'package'))
            self.assertEqual(jobs[-1][2][-1], 'wireguard-tools')
            self.assertNotIn('nftables', jobs[-1][2])
            missing.update({'nft', 'ip'})
            with self.assertRaises(wg.Error):
                self.sys.handle(apply)
            expected = 'iproute' if manager in ('dnf', 'yum', 'microdnf') else 'iproute2'
            self.assertEqual(self.sys.handle(request)['packages'], ['wireguard-tools', expected, 'nftables'])
            missing.add('systemctl')
            self.assertFalse(self.sys.handle(request)['packages'])
        self.assertEqual(len(jobs), 6)
        self.assertEqual(self.host.user_file.read_bytes(), b'users')
        self.assertFalse(self.host.live or self.host.enabled)
        missing.remove('systemctl')
        self.sys.manager = lambda: ('emerge', '/usr/bin/emerge')
        self.assertEqual(self.sys.handle(request)['packages'], ['net-vpn/wireguard-tools', 'sys-apps/iproute2', 'net-firewall/nftables'])
        self.assertEqual(self.sys.missing_packages()[2][:6], ['/usr/bin/emerge', '--ask=n', '--quiet-build=y', '--color=n', '--nospinner', '--noreplace'])
        self.sys.manager = lambda: ('apk', '/sbin/apk')
        self.assertFalse(self.sys.handle(request)['packages'])
        self.sys.manager = lambda: ('unknown', '/bin/unknown')
        self.assertFalse(self.sys.handle(request)['packages'])
        self.sys.manager = lambda: ('apt', '/bin/apt-get')
        self.sys.job = lambda: dict(kind='package', running=True, log='Waiting')
        busy = self.sys.handle(dict(request, watchInstall=True))
        self.assertTrue(busy['busy'] and busy['job']['running'])
        with self.assertRaises(wg.Error):
            self.sys.handle(dict(apply, snapshot=busy['snapshot']))
        self.assertEqual(len(jobs), 6)

    def test_key_only_on_server(self):
        self.assertEqual(self.key['key'], key(1))
        self.assertEqual(self.key['key'], self.host.apply('prepare')['key'])
        self.assertEqual(sum(cmd[1] == 'genkey' for cmd in self.host.calls), 1)
        self.assertNotIn(key(99), repr(self.key))
        self.assertEqual(Path(self.sys.identity).stat().st_mode & 0o777, 0o600)
        self.assertEqual(Path(self.sys.folder).stat().st_mode & 0o777, 0o700)
        response = self.host.apply('activate')
        self.assertNotIn(key(99), repr(response) + repr(self.host.calls) + Path(self.sys.plan).read_text())
        self.assertIn(key(99), self.host.wg_text)
        self.assertLess(len(source.encode()), 136 * 1024)
        self.assertEqual(Path(self.sys.script).read_text(), source)
        self.assertIn(' -I ', Path(self.sys.service).read_text())

    def test_hub(self):
        local, peers = wg.topology(plan(), GID, LOCAL)
        self.assertEqual([p for _, p in peers], [['10.80.0.2/32', '192.168.2.12/32'], ['10.80.0.3/32', '192.168.3.12/32']])
        firewall = self.sys.firewall(local, peers, 'eth0').decode()
        self.assertIn('iifname "%s" oifname "%s"' % (self.sys.dev, self.sys.dev), firewall)
        self.assertIn('ip daddr { 192.168.1.12/32 } masquerade', firewall)
        self.assertNotIn('192.168.1.0/24 accept', firewall)

    def test_spoke(self):
        data = plan()
        data['sites'][2].update(access='all', devices=[])
        local, peers = wg.topology(data, GID, '2'*32)
        self.assertEqual(len(peers), 1)
        self.assertEqual(peers[0][0]['key'], key(1))
        self.assertEqual(peers[0][1], ['10.80.0.1/32', '192.168.1.12/32', '10.80.0.3/32', '192.168.3.0/24'])
        self.assertFalse(local['listen'])

    def test_mesh(self):
        data = plan()
        data['mesh'] = True
        data['sites'][0]['hub'] = False
        with self.assertRaises(wg.Error):
            wg.topology(data, GID, LOCAL)
        data['sites'][1].update(listen=True, host='203.0.113.4')
        data['sites'][2].update(access='none', devices=[])
        data['sites'][0]['nat'] = False
        self.host.apply('activate', data)
        self.assertIn('Endpoint = 203.0.113.4:51821', self.host.wg_text)
        self.assertIn('PersistentKeepalive = 25', self.host.wg_text)
        self.assertNotIn('192.168.3.', self.host.wg_text)
        self.assertNotIn(b'ip daddr { 192.168.1.12/32 } masquerade', self.host.tables[self.sys.table])

    def test_private_network_boundaries(self):
        for value in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '172.31.255.252/30'):
            with self.subTest(value=value):
                self.assertEqual(str(wg.network(value)), value)
        for value in ('10.0.0.0/7', '172.32.0.0/24', '192.168.0.0/15', '10.0.0.0/31', '10.0.0.1/24'):
            with self.subTest(value=value), self.assertRaises(wg.Error):
                wg.network(value)

    def test_refused(self):
        for field, value in [('port', 51820), ('port', 53), ('host', '10.77.0.1'), ('port', 0), ('port', 1.5), ('lan', '10.77.0.0/24'),
                             ('lan', '10.0.0.0/8'), ('lan', '10.80.0.0/24'), ('lan', '192.168.3.0/24'),
                             ('lan', '0.0.0.0/0'), ('lan', '1.1.1.0/24'), ('lan', '192.168.1.1/24'),
                             ('host', 'h\n[Peer]'), ('host', '127.0.0.1'), ('hub', False), ('listen', False),
                             ('address', '10.80.0.2'), ('address', '10.80.0.0'), ('devices', ['192.168.2.3']),
                             ('devices', ['192.168.1.0']), ('devices', []), ('nat', 1), ('id', '../a'),
                             ('key', key(3)), ('key', key(0)), ('key', key(7)), ('private', 'secret')]:
            data = plan()
            data['sites'][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(wg.Error):
                self.host.request('activate', data=data)
        for net in ('10.77.0.0/24', '10.77.0.0/16', '0.0.0.0/0', '::/0'):
            data = plan()
            data['subnet'] = net
            with self.assertRaises(wg.Error):
                self.host.request('activate', data=data)
        self.assertFalse(self.host.live)

    def test_snapshot(self):
        snap = self.host.request('activate')['snapshot']
        data = plan()
        data['sites'][0]['port'] += 1
        with self.assertRaises(wg.Error):
            self.host.request('activate', 'apply', snap, data)
        with self.assertRaises(wg.Error):
            self.host.request('activate', 'apply', '')
        self.assertFalse(self.host.live)

    def test_route_checks(self):
        for route in ['10.80.0.2/32', '192.168.3.0/24', '10.80.0.0/16']:
            self.host.routes = [dict(dst=route, dev='tun0')]
            with self.assertRaises(wg.Error):
                self.host.request('activate')
        self.host.routes = []
        self.sys.client = wg.ipaddress.ip_address('192.168.2.12')
        with self.assertRaises(wg.Error):
            self.host.request('activate')
        self.sys.client = wg.ipaddress.ip_address('::ffff:192.168.2.12')
        with self.assertRaises(wg.Error):
            self.host.request('activate')
        self.sys.client = None
        self.host.listen['wg0'] = 51821
        with self.assertRaises(wg.Error):
            self.host.request('activate')

    def test_route_index_boundaries(self):
        prefixes = ['10.0.0.64/26', '10.0.0.68/32', '10.0.0.129/32', 'fd10::4/126', 'fd10::9/128']
        targets = wg.RouteIndex(prefixes)
        networks = [wg.ipaddress.ip_network(prefix) for prefix in prefixes]
        for prefix in ['10.0.0.0/26', '10.0.0.63', '10.0.0.64', '10.0.0.127', '10.0.0.128',
                       '10.0.0.128/31', '10.0.0.130/31', '10.0.0.0/24', 'fd10::/126',
                       'fd10::4', 'fd10::7', 'fd10::8', 'fd10::8/127', 'fd10::/64', 'fd10::a']:
            query = wg.ipaddress.ip_network(prefix)
            same = [net for net in networks if net.version == query.version]
            with self.subTest(prefix=prefix):
                self.assertEqual(targets.overlaps(query.network_address, query.broadcast_address),
                                 any(net.overlaps(query) for net in same))
                self.assertEqual(query.network_address in targets, any(query.network_address in net for net in same))
        self.assertNotIn(wg.ipaddress.ip_address('::a00:40'), targets)

    def test_user_handshake_route(self):
        self.host.users(True)
        self.host.endpoints = b'nito-wg0\tpeer\t192.168.3.12:58413\n'
        with self.assertRaises(wg.Error):
            self.host.apply('activate')
        self.assertFalse(self.host.live)
        self.check_users()
        self.host.endpoints = b'nito-wg0\tpeer\t(none)\nnito-wg0\tpeer2\t[2001:db8::1]:51820\n'
        self.host.apply('activate')
        self.check_users()

    def dual(self):
        data = plan()
        for i, site in enumerate(data['sites'], 1):
            site.update(family='46', lan6='fd%d0::/64' % i)
            site['devices'].append('fd%d0::12' % i)
        data['sites'][0]['host'] = '2001:db8::1'
        data['sites'][2].update(family='6', lan='', devices=['fd30::12'])
        return data

    def test_routing_families(self):
        data = self.dual()
        local, peers = wg.topology(data, GID, LOCAL)
        self.assertEqual(wg.tunnel6(GID, local), 'fd5a:aaaa:aaaa:aaaa::a50:1')
        self.assertEqual(peers[0][1], ['10.80.0.2/32', '192.168.2.12/32',
                                      'fd5a:aaaa:aaaa:aaaa::a50:2/128', 'fd20::12/128'])
        self.assertEqual(peers[1][1], ['fd5a:aaaa:aaaa:aaaa::a50:3/128', 'fd30::12/128'])
        rules = self.sys.firewall(local, peers, 'eth0').decode()
        self.assertIn('ip6 daddr { fd10::12/128 } masquerade', rules)
        self.assertIn('ip daddr { 192.168.1.12/32 } masquerade', rules)
        local, peers = wg.topology(data, GID, '3'*32)
        self.assertEqual(len(peers), 1)
        self.assertEqual(len(peers[0][1]), 4)
        self.assertTrue(all(':' in v for v in peers[0][1]))
        self.assertNotIn(' ip ', self.sys.firewall(local, peers, 'eth0').decode())
        data['sites'][1] = site(2)
        local, peers = wg.topology(data, GID, '2'*32)
        self.assertEqual(peers[0][1], ['10.80.0.1/32', '192.168.1.12/32'])
        data['sites'][0] = site(1)
        with self.assertRaises(wg.Error):
            wg.topology(data, GID, LOCAL)

    def test_ipv6_rejections(self):
        for k, v in [('family', '64'), ('family', True), ('lan6', '::/0'), ('lan6', 'fe80::/64'),
                     ('lan6', 'fd77:6e69:746f::/64'), ('lan6', 'fd20::/64'), ('lan6', 'fd10::1/64'),
                     ('lan6', 'fd5a:aaaa:aaaa:aaaa::/64'), ('host', '::1'), ('host', '::ffff:10.77.0.2'),
                     ('host', 'fe80::1%eth0'), ('devices', ['fd10::1%eth0']), ('devices', ['fd10::']),
                     ('devices', ['fd20::1']), ('devices', ['fd10::1', 'fd10::1'])]:
            data = self.dual()
            data['sites'][0][k] = v
            with self.assertRaises(wg.Error):
                wg.topology(data, GID, LOCAL)
        data = self.dual()
        data['mesh'] = True
        data['sites'][0]['hub'] = False
        data['sites'][1].update(host='2001:db8::2', listen=True)
        local, peers = wg.topology(data, GID, '3'*32)
        self.assertEqual(len(peers), 2)
        self.assertTrue(all(':' in ip for _, ranges in peers for ip in ranges))

    def test_ipv6_route_guard(self):
        local, peers = wg.topology(self.dual(), GID, LOCAL)
        run = self.sys.run_site
        route = []
        interface = dict(ifname='eth0', addr_info=[dict(family='inet6', local='fd10::2', prefixlen=64)])

        def inspect(name, *args, **kwargs):
            if name == 'ip' and '-6' in args:
                return wg.encoded([{}, interface] if 'address' in args else route)
            return run(name, *args, **kwargs)

        with patch.object(self.sys, 'run_site', side_effect=inspect):
            self.assertEqual(self.sys.check_routes(local, peers), 'eth0')
            for conflict in ['fd20::12/128', 'fd30::/64', 'fd5a:aaaa:aaaa:aaaa::/64']:
                route[:] = [dict(dst=conflict, dev='tun0')]
                with self.assertRaises(wg.Error):
                    self.sys.check_routes(local, peers)
            route.clear()
            self.sys.client = wg.ipaddress.ip_address('fd20::12')
            with self.assertRaises(wg.Error):
                self.sys.check_routes(local, peers)
            self.sys.client = None
            self.host.endpoints = b'nito-wg0\tpeer\t[fd30::12]:51820\n'
            with self.assertRaises(wg.Error):
                self.sys.check_routes(local, peers)
            self.host.endpoints = b''
            interface['ifname'] = 'eth1'
            with self.assertRaises(wg.Error):
                self.sys.check_routes(local, peers)

    def test_inactive_interface_at_boot(self):
        run = self.sys.run_site

        def boot(name, *args, **kwargs):
            output = run(name, *args, **kwargs)
            if name == 'ip' and args == ('-j', '-4', 'address', 'show', 'up'):
                return wg.encoded([{}] + json.loads(output) + [{}])
            return output

        with patch.object(self.sys, 'run_site', side_effect=boot):
            self.host.apply('activate')
        self.assertTrue(self.host.live)

    def test_delayed_ipv4_at_boot(self):
        run = self.sys.run_site
        local, peers = wg.topology(plan(), GID, LOCAL)
        pending = [True, True, True]

        def boot(name, *args, **kwargs):
            if name == 'ip' and args == ('-j', '-4', 'address', 'show', 'up') and pending:
                pending.pop()
                return b'[]'
            return run(name, *args, **kwargs)

        with patch.object(self.sys, 'run_site', side_effect=boot), patch.object(wg.time, 'sleep') as sleep:
            with self.assertRaises(wg.Error):
                self.sys.check_routes(local, peers)
            sleep.assert_not_called()
            self.assertEqual(self.sys.check_routes(local, peers, starting=True), 'eth0')
            self.assertEqual(sleep.call_count, 2)
            pending.extend([True] * 25)
            with self.assertRaises(wg.Error):
                self.sys.check_routes(local, peers, starting=True)
            self.assertEqual(sleep.call_count, 22)

    def test_wireguard_without_peers_at_boot(self):
        self.host.users(True)
        self.host.endpoints = b'nito-wg0\t'
        self.host.apply('activate')
        self.check_users()
        self.host.endpoints = b'wg1\tnito-wg0\tpeer\t192.168.3.12:58413\n'
        with self.assertRaises(wg.Error):
            self.host.request('activate')
        self.host.endpoints = b'wg1\tnito-wg0\tpeer\t(none)\nwg2\twg3\t'
        self.host.request('activate')
        self.assertTrue(self.host.live)
        self.check_users()

    def test_udp_guard(self):
        (self.host.home / 'proc/net').mkdir()
        (self.host.home / 'proc/net/udp6').write_text('header\n0: 0000000000000000:CA6D other\n')
        with self.assertRaises(wg.Error):
            self.host.apply('activate')
        self.assertFalse(self.host.live)

    def test_reject_user_vpn_endpoint(self):
        data = plan()
        data['sites'][1].update(host='peer.example', listen=True)
        with patch.object(wg.socket, 'getaddrinfo', return_value=[(None, None, None, None, ('10.77.0.2', 51821))]):
            with self.assertRaises(wg.Error):
                self.host.apply('activate', data)
        self.assertFalse(self.host.live or self.host.enabled)
        self.assertFalse(self.host.interfaces)

    def test_endpoint_fallback(self):
        data = plan()
        data['sites'][1].update(host='peer.example', listen=True)
        run = self.sys.run_site
        probes = []

        def route(name, *args, **kwargs):
            if name == 'ip' and args[:2] == ('route', 'get'):
                probes.append(args[2])
                return None if args[2] == '203.0.113.4' else b'via eth0'
            return run(name, *args, **kwargs)

        answers = [(wg.socket.AF_INET, 0, 0, '', (ip, 51821)) for ip in
                   ('10.77.0.2', '127.0.0.1', '192.168.3.12', '10.80.0.70', '203.0.113.4')]
        answers.append((wg.socket.AF_INET6, 0, 0, '', ('2001:db8::7', 51821, 0, 0)))
        self.host.users(True)
        with patch.object(wg.socket, 'getaddrinfo', return_value=answers), patch.object(self.sys, 'run_site', side_effect=route):
            self.host.apply('activate', data)
        self.assertIn('Endpoint = [2001:db8::7]:51821', self.host.wg_text)
        self.assertEqual(probes, ['203.0.113.4', '2001:db8::7'])
        self.check_users()

    def test_bad_endpoint_keeps_running_group(self):
        self.host.users(True)
        self.host.apply('activate')
        data = plan()
        data['sites'][1].update(host='peer.example', listen=True)
        self.host.calls.clear()
        invalid = [(wg.socket.AF_INET, 0, 0, '', ('10.77.0.2', 51821))]
        for answers in (invalid, [], wg.socket.gaierror()):
            def resolve(*args):
                if isinstance(answers, Exception):
                    raise answers
                return answers

            with patch.object(wg.socket, 'getaddrinfo', side_effect=resolve), self.assertRaises(wg.Error):
                self.host.apply('activate', data)
            self.assertFalse(any(cmd[:2] == ['systemctl', 'stop'] for cmd in self.host.calls))
            self.assertTrue(self.host.live and self.host.enabled)
            self.assertEqual(json.loads(Path(self.sys.plan).read_text())['plan'], plan())
            self.check_users()

    def test_key_and_file_ownership(self):
        with self.assertRaises(wg.Error):
            self.sys.credentials('2'*32)
        path = Path(self.sys.identity)
        path.chmod(0o644)
        with self.assertRaises(wg.Error):
            self.host.request('activate')
        path.unlink()
        path.symlink_to(self.host.user_file)
        with self.assertRaises(wg.Error):
            self.host.apply('prepare')
        self.assertEqual(self.host.user_file.read_bytes(), b'users')

    def test_foreign_resources(self):
        self.host.interfaces[self.sys.dev] = 'other'
        with self.assertRaises(wg.Error):
            self.host.request('activate')
        del self.host.interfaces[self.sys.dev]
        self.host.tables[self.sys.table] = b'other'
        with self.assertRaises(wg.Error):
            self.host.request('activate')
        self.assertEqual(self.host.tables[self.sys.table], b'other')
        self.host.tables.clear()
        Path(self.sys.service).write_text('unrelated')
        with self.assertRaises(wg.Error):
            self.host.apply('activate')
        self.assertEqual(Path(self.sys.service).read_text(), 'unrelated')

    def check_users(self):
        self.assertEqual(self.host.user_file.read_bytes(), b'users')
        self.assertEqual(self.host.user_unit.read_bytes(), b'wg')
        self.assertEqual(self.host.tables['nito_wg0'], b'users only')
        self.assertEqual(self.host.listen['nito-wg0'], 51820)
        self.assertIn(dict(dev='nito-wg0', dst='10.77.0.0/24'), self.host.routes)
        self.assertTrue(self.sys.global_forwarding())
        self.assertEqual(self.sys.forwarding('eth0'), '1')

    def test_users_first(self):
        self.host.users(True)
        self.host.apply('activate')
        self.check_users()
        self.host.apply('activate')
        self.check_users()
        self.host.apply('stop')
        self.check_users()
        self.assertFalse(Path(self.sys.service).exists())
        self.assertTrue(Path(self.sys.identity).exists())
        self.assertFalse(self.host.enabled)
        self.assertEqual(self.host.interfaces, {'nito-wg0': ''})

    def test_existing_service_during_sites(self):
        older = types.ModuleType('nito_users')
        old = source.split((SRC / 'server_site_remote.py').read_text())[0] + (SRC / 'server_wireguard_remote.py').read_text()
        exec(compile(old, '<users>', 'exec'), older.__dict__)
        self.host.apply('activate')
        live = deepcopy((self.host.interfaces, self.host.tables, self.host.listen, self.host.routes))
        user = older.WireSystem({}, self.sys.root, owner=os.getuid())
        user.read = lambda: dict(peers=[])
        user.tool = lambda name: name
        def probe(args, data=None, timeout=20):
            self.assertIn(args, (['ip', '-j', '-d', 'link', 'show', 'dev', 'nito-wg0'],
                                 ['nft', 'list', 'table', 'inet', 'nito_wg0']))
            return 1, b'', b''
        user.run = probe
        received = []
        def run(tool, *args, data=None):
            received.append((tool, args))
            if tool == 'ip' and 'route' in args:
                return wg.encoded(self.host.routes)
            if tool == 'ip':
                self.assertIn('nito-wg0', args)
                if 'add' in args and 'link' in args:
                    self.host.interfaces['nito-wg0'] = ''
                if 'delete' in args:
                    del self.host.interfaces['nito-wg0'], self.host.listen['nito-wg0']
            elif tool == 'wg':
                self.assertIn('nito-wg0', args)
                self.assertIn('51820', args)
                self.host.listen['nito-wg0'] = 51820
            elif tool == 'nft':
                if data:
                    self.assertNotIn(self.sys.table.encode(), data)
                    self.assertNotIn(self.sys.dev.encode(), data)
                    self.assertNotIn(b'flush ruleset', data)
                    if b'create table inet nito_wg0' in data:
                        self.host.tables['nito_wg0'] = data
                else:
                    self.assertEqual(args, ('delete', 'table', 'inet', 'nito_wg0'))
                    del self.host.tables['nito_wg0']
            else:
                raise AssertionError(tool)
            return b''
        user.wg_run = run
        stop = []
        def sample(first=False, final=False):
            self.assertEqual(self.host.tables[self.sys.table], live[1][self.sys.table])
            self.assertEqual(self.host.listen[self.sys.dev], 51821)
            user.routes([])
            if first:
                stop[0]()
        user.sample = sample
        with patch.object(older.signal, 'signal', side_effect=lambda _, f:stop.append(f)), patch.dict(os.environ, {'NOTIFY_SOCKET':''}):
            user.serve()
        self.assertIn(('ip', ('link','delete','dev','nito-wg0','type','wireguard')), received)
        self.assertEqual(live, (self.host.interfaces, self.host.tables, self.host.listen, self.host.routes))
        self.assertTrue(self.host.live)
        self.assertEqual(self.sys.forwarding('eth0'), '1')

    def test_sites_first(self):
        self.host.apply('activate')
        self.assertFalse(self.sys.global_forwarding())
        initial = deepcopy((self.host.interfaces, self.host.tables, self.host.routes, self.host.listen))
        self.host.users(True)
        self.check_users()
        self.host.users(False)
        self.assertEqual(initial, (self.host.interfaces, self.host.tables, self.host.routes, self.host.listen))
        self.host.users(True)
        self.host.apply('stop')
        self.check_users()

    def test_shared_lan(self):
        self.host.apply('activate')
        self.sys.select('b'*32)
        self.sys.lan_forward('eth0')
        self.host.apply('stop')
        self.assertEqual(self.sys.forwarding('eth0'), '1')
        self.sys.select('b'*32)
        self.sys.lan_forward()
        self.assertEqual(self.sys.forwarding('eth0'), '0')

    def test_ufw_rules(self):
        self.host.wall = 'ufw'
        self.host.ufw = ['allow 22/tcp']
        state = self.host.apply('activate')
        self.assertTrue(state['active'])
        self.assertFalse(state['firewallWarning'])
        dev = self.sys.dev
        self.assertEqual(self.host.ufw, ['allow 22/tcp', 'allow 51821/udp', 'route allow in on eth0 out on ' + dev,
                                         'route allow in on %s out on eth0' % dev, 'route allow in on %s out on %s' % (dev, dev)])
        again = self.host.apply('activate')
        self.assertFalse(again['firewallWarning'])
        self.assertEqual(len(self.host.ufw), 5)
        self.host.apply('stop')
        self.assertEqual(self.host.ufw, ['allow 22/tcp'])
        self.assertFalse(os.path.exists(self.sys.walls))

    def test_ufw_keeps_rules_it_did_not_add(self):
        self.host.wall = 'ufw'
        self.host.ufw = ['allow 51821/udp']
        self.host.apply('activate')
        self.host.apply('stop')
        self.assertEqual(self.host.ufw, ['allow 51821/udp'])

    def test_no_active_firewall(self):
        state = self.host.apply('activate')
        self.assertFalse(state['firewallWarning'])
        self.assertFalse(any(cmd[0] in ('ufw', 'firewall-cmd') for cmd in self.host.calls))
        self.host.wall = None
        self.host.system.tool = lambda name: name
        self.host.apply('stop')
        self.assertEqual(self.host.ufw, [])

    def test_firewalld_rules(self):
        self.host.wall = 'firewalld'
        self.sys.port = 22
        self.sys.login = dict(self.sys.login, server='192.168.1.2')
        state = self.host.apply('activate')
        self.assertFalse(state['firewallWarning'])
        self.assertEqual(self.host.reloads, 1)
        for layer in self.host.fwd.values():
            self.assertIn(('public', '51821/udp'), layer['ports'])
            self.assertEqual(layer['interfaces'], {self.sys.dev: 'nito-s2s'})
            self.assertEqual(layer['ingress'], {'public'})
            self.assertIn('nito-s2s-in', layer['policies'])
        self.host.apply('activate')
        self.assertEqual(self.host.reloads, 1)
        self.host.apply('stop')
        for layer in self.host.fwd.values():
            self.assertFalse(layer['ports'] or layer['interfaces'] or layer['ingress'])
        self.assertFalse(os.path.exists(self.sys.walls))

    def test_firewalld_reload_needs_ssh(self):
        self.host.wall = 'firewalld'
        self.sys.port = 2222
        state = self.host.apply('activate')
        self.assertTrue(state['active'])
        self.assertTrue(state['firewallWarning'])
        self.assertEqual(self.host.reloads, 0)
        self.assertIn(('public', '51821/udp'), self.host.fwd['runtime']['ports'])
        self.host.apply('stop')
        self.assertFalse(self.host.fwd['runtime']['ports'] or self.host.fwd['permanent']['ports'])

    def test_rollback(self):
        self.host.users(True)
        self.host.fail_once = ['ip', '-batch']
        with self.assertRaises(wg.Error):
            self.host.apply('activate')
        self.assertFalse(self.host.enabled or self.host.live)
        self.assertFalse(Path(self.sys.service).exists())
        self.check_users()
        self.host.apply('activate')
        self.host.fail_once = ['wg', 'setconf']
        changed = plan()
        changed['sites'][0]['port'] += 1
        with self.assertRaises(wg.Error):
            self.host.apply('activate', changed)
        self.assertEqual(json.loads(Path(self.sys.plan).read_text())['plan'], plan())
        self.assertTrue(self.host.live and self.host.enabled)
        self.assertEqual(self.host.listen[self.sys.dev], 51821)
        self.check_users()

if __name__ == '__main__':
    unittest.main()
