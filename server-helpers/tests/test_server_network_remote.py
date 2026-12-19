import importlib.util
import ipaddress
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('server_network_remote', ROOT / 'src/server_network_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)

TOOLS = ('ip', 'sh', 'cp', 'rm')
ETH0, ETH1 = '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222'
LOGIN = {'uid': 1000, 'user': 'admin1', 'client': '198.51.100.7', 'server': '192.0.2.10', 'session': 'aaaaaaaaaaaaaaaa'}
OTHER = dict(LOGIN, session='bbbbbbbbbbbbbbbb')
UNKNOWN_SESSION = 'Nito cannot tell which network card carries this SSH connection, so nothing can be changed here.'
INVALID = 'The server management request is invalid.'
CHANGED = 'The server changed since it was shown. Nito read it again; check and repeat the change.'
BLOCKED = 'This action is not available on this server.'
WOULD_CUT = 'This change would cut the SSH connection of Nito. Nothing was changed.'
BAD_ADDRESS = 'The address is not valid for this network card.'
USED_ADDRESS = 'This address is already in use on this server.'
BAD_GATEWAY = 'The gateway cannot be reached from an address of this network card.'
NEEDED = 'Other addresses or routes depend on this address. Remove or change those first.'
WAITING = 'A network change is still waiting for its check. Try again in a minute.'
BAD_DNS = 'The DNS servers are not valid.'
BAD_SEARCH = 'The search domains are not valid.'
BAD_HOST = 'The host name is not valid.'
BAD_TARGET = 'The address or name is not valid.'
BAD_DESTINATION = 'The destination is not a valid network for this network card.'
ROUTE_EXISTS = 'This route already exists on this server.'
NO_DNS = 'The DNS servers of this server cannot be read, so its address cannot be made fixed.'
PING = '''PING 192.0.2.80 (192.0.2.80) 56(84) bytes of data.
64 bytes from 192.0.2.80: icmp_seq=1 ttl=64 time=0.412 ms

--- 192.0.2.80 ping statistics ---
3 packets transmitted, 2 received, 33% packet loss, time 2003ms
rtt min/avg/max/mdev = 0.398/0.405/0.412/0.007 ms
'''

def address(text, **more):
    value = ipaddress.ip_interface(text)
    return dict({'family': 'inet' if value.version == 4 else 'inet6', 'local': str(value.ip), 'prefixlen': value.network.prefixlen,
                 'scope': 'link' if value.ip.is_link_local else 'global'}, **more)

def link(index, name, addresses=(), up=True, kind='', **more):
    return dict({'index': index, 'name': name, 'up': up, 'carrier': up, 'mtu': 1500, 'kind': kind, 'type': 'ether', 'master': '', 'parent': '',
                 'mac': '52:54:00:00:00:%02x' % index, 'device': not kind, 'addresses': list(addresses)}, **more)

class Server:
    def __init__(self, folder, tools=TOOLS):
        self.root = pathlib.Path(folder)
        self.calls, self.refuse, self.spawned = [], set(), []
        self.json, self.starts, self.plan, self.generates = True, True, None, True
        self.links = {entry['name']: entry for entry in (
            link(1, 'lo', [address('127.0.0.1/8'), address('::1/128')], kind='', type='loopback', mac='00:00:00:00:00:00', device=False),
            link(2, 'eth0', [address('192.0.2.10/24'), address('192.0.2.11/24', secondary=True), address('2001:db8:1::10/64'), address('fe80::1/64')]),
            link(3, 'eth1', [address('10.20.0.5/24', dynamic=True)]),
            link(4, 'eth2', up=False),
            link(5, 'br0', [address('172.16.0.1/24')], kind='bridge'),
            link(6, 'eth3', master='br0'),
            link(7, 'wg0', [address('10.99.0.1/24')], kind='wireguard', type='none', mac=''),
            link(8, 'veth1', kind='veth'),
            link(9, 'eth0.10', [address('10.10.0.2/24')], kind='vlan', parent='eth0'))}
        self.routes = {4: [{'dst': 'default', 'gateway': '192.0.2.1', 'dev': 'eth0', 'protocol': 'static', 'metric': 100},
                           {'dst': '10.50.0.0/16', 'gateway': '10.20.0.1', 'dev': 'eth1', 'protocol': 'static'}],
                       6: [{'dst': 'default', 'gateway': 'fe80::ff', 'dev': 'eth0', 'protocol': 'ra', 'metric': 1024}]}
        self.manager, self.profiles, self.resolved = {}, {}, ''
        for name in ('etc', 'bin', 'run', 'proc/sys/net/ipv4/conf/all'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        for tool in tools:
            (self.root / 'bin' / tool).write_text('')
        (self.root / 'proc/sys/net/ipv4/conf/all/promote_secondaries').write_text('0\n')
        (self.root / 'proc/sys/kernel').mkdir(parents=True)
        (self.root / 'proc/sys/kernel/hostname').write_text('web01.example.test\n')
        (self.root / 'etc/hostname').write_text('web01.example.test\n')
        (self.root / 'etc/hosts').write_text('127.0.0.1 localhost\n127.0.1.1 web01.example.test web01\n192.0.2.77 web01-db\n')
        self.pings, self.renames, self.duplex = PING, True, {}
        (self.root / 'etc/resolv.conf').write_text('# office\nsearch example.test\nnameserver 192.0.2.53\nnameserver 192.0.2.54\noptions timeout:2\n')
        self.connected()
        self.publish()

    def network(self, login=LOGIN):
        return REMOTE.Network(login, root=str(self.root), programs=(str(self.root / 'bin'),), run=self.run, trusted=lambda path: path,
                              owner=os.getuid(), spawn=self.spawn)

    def networkmanager(self):
        (self.root / 'bin/nmcli').write_text('')
        self.manager = {'lo': ('loopback', 'unmanaged', ''), 'eth0': ('ethernet', 'connected', ETH0), 'eth1': ('ethernet', 'connected', ETH1),
                        'eth2': ('ethernet', 'unavailable', ''), 'br0': ('bridge', 'connected (externally)', '')}
        self.profiles = {ETH0: {'file': '/etc/NetworkManager/system-connections/eth0.nmconnection', 'ipv4.method': 'manual',
                                'ipv4.addresses': '192.0.2.10/24,192.0.2.11/24', 'ipv4.gateway': '192.0.2.1', 'ipv4.dns': '192.0.2.53',
                                'ipv4.ignore-auto-dns': 'no', 'ipv6.method': 'auto', 'ipv6.addresses': '2001:db8:1::10/64', 'ipv6.gateway': '',
                                'ipv6.dns': '', 'ipv6.ignore-auto-dns': 'no', '802-3-ethernet.mtu': 'auto'},
                         ETH1: {'file': '/run/NetworkManager/system-connections/netplan-eth1.nmconnection', 'ipv4.method': 'auto', 'ipv4.addresses': '',
                                'ipv4.gateway': '', 'ipv4.dns': '', 'ipv4.ignore-auto-dns': 'no', 'ipv6.method': 'disabled', 'ipv6.addresses': '',
                                'ipv6.gateway': '', 'ipv6.dns': '', 'ipv6.ignore-auto-dns': 'no'}}

    def spawn(self, launch, environment):
        self.spawned.append(launch)
        if self.starts:
            pathlib.Path(launch[2] + '-started').write_text('1\n')

    def netplan(self):
        (self.root / 'bin/netplan').write_text('')
        (self.root / 'etc/netplan').mkdir(mode=0o755)
        links = self.root / 'run/systemd/netif/links'
        links.mkdir(parents=True)
        (links / '3').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n')
        (links / '5').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-br0.network\n')
        (links / '4').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-lan.network\n')
        self.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        self.plan = {'ethernets': {'eth1': {'addresses': ['10.20.0.5/24'], 'routes': [{'to': '10.50.0.0/16', 'via': '10.20.0.1'}]}},
                     'bridges': {'br0': {'addresses': ['172.16.0.1/24', '2001:db8:5::1/64'], 'interfaces': ['eth3']}}}

    def merged(self):
        plan = json.loads(json.dumps(self.plan))
        target = self.root / REMOTE.NETPLAN_FILE
        joins = getattr(self, 'joins', True)
        if target.exists():
            for section, cards in json.loads(target.read_text())['network'].items():
                if section == 'version':
                    continue
                for name, values in cards.items():
                    entry = plan.setdefault(section, {}).setdefault(name, {})
                    for key, value in values.items():
                        entry[key] = entry.get(key, []) + value if isinstance(value, list) and joins else value
        return plan

    def netplan_tool(self, rest):
        if rest[:1] == ['generate']:
            return (0, '') if self.generates else (1, 'Error in network definition')
        value = self.merged()
        for part in rest[1].split('.'):
            value = value.get(part) if isinstance(value, dict) else None
        if value is None:
            return 0, 'null\n'
        if isinstance(value, list):
            return 0, ''.join('- %s\n' % (('"%s"' % item) if isinstance(item, str) and ':' in item else item) for item in value)
        if isinstance(value, dict):
            return 0, ''.join('%s: %s\n' % item for item in value.items())
        return 0, '%s\n' % value

    def publish(self):
        shutil.rmtree(self.root / 'sys', ignore_errors=True)
        for item in self.links.values():
            base = self.root / 'sys/class/net' / item['name']
            base.mkdir(parents=True)
            (base / 'speed').write_text('1000\n' if item['device'] and item['up'] else '-1\n')
            (base / 'duplex').write_text(self.duplex.get(item['name'], 'unknown') + '\n')
            (base / 'statistics').mkdir()
            (base / 'statistics/rx_bytes').write_text('%d\n' % (item['index'] * 1000))
            (base / 'statistics/tx_bytes').write_text('%d\n' % (item['index'] * 10))
            for name, text in (('ifindex', item['index']), ('flags', '0x1003' if item['up'] else '0x1002'), ('mtu', item['mtu']), ('address', item['mac']),
                               ('type', {'loopback': 772, 'ether': 1}.get(item['type'], 65534)), ('carrier', 1 if item['up'] and item['carrier'] else 0),
                               ('uevent', 'INTERFACE=%s\n' % item['name'] + ('DEVTYPE=%s' % item['kind'] if item['kind'] in ('vlan', 'wireguard') else ''))):
                (base / name).write_text('%s\n' % text)
            if item['kind'] == 'bridge':
                (base / 'bridge').mkdir()
            if item['kind'] == 'veth':
                (base / 'tun_flags').write_text('0x1002\n')
            if item['master']:
                (base / 'master').symlink_to(self.root / 'sys/class/net' / item['master'])
            if item['parent']:
                (base / ('lower_' + item['parent'])).mkdir()
            if item['device']:
                (self.root / 'sys/drivers/virtio_net').mkdir(parents=True, exist_ok=True)
                (base / 'device').mkdir()
                (base / 'device/driver').symlink_to(self.root / 'sys/drivers/virtio_net')
            folder = self.root / 'proc/sys/net/ipv4/conf' / item['name']
            folder.mkdir(parents=True, exist_ok=True)
            if not (folder / 'promote_secondaries').exists():
                (folder / 'promote_secondaries').write_text('0\n')
        for item in self.links.values():
            if item['master']:
                (self.root / 'sys/class/net' / item['master'] / ('lower_' + item['name'])).mkdir()

    def connected(self):
        for family in (4, 6):
            self.routes[family] = [route for route in self.routes[family] if route.get('protocol') != 'kernel']
        for item in self.links.values():
            for entry in item['addresses'] if item['up'] else []:
                value = ipaddress.ip_interface('%s/%d' % (entry['local'], entry['prefixlen']))
                route = {'dst': str(value.network), 'dev': item['name'], 'protocol': 'kernel', 'scope': 'link', 'prefsrc': entry['local']}
                if not any(known['dst'] == route['dst'] and known['dev'] == route['dev'] for known in self.routes[value.version]):
                    self.routes[value.version].append(route)

    def onlink(self, name, gateway):
        found = ipaddress.ip_address(gateway)
        return found.is_link_local or any(found in ipaddress.ip_interface('%s/%d' % (entry['local'], entry['prefixlen'])).network
                                          for entry in self.links[name]['addresses'])

    def lookup(self, target):
        found = ipaddress.ip_address(target)
        best = None
        for route in self.routes[found.version]:
            network = ipaddress.ip_network('0.0.0.0/0' if found.version == 4 else '::/0') if route['dst'] == 'default' else ipaddress.ip_network(route['dst'])
            if found in network and self.links[route['dev']]['up']:
                rank = (-network.prefixlen, route.get('metric', 0))
                if best is None or rank < best[0]:
                    best = (rank, route)
        return best[1] if best else None

    def ip(self, rest):
        family = 6 if '-6' in rest else 4
        rest = [word for word in rest if word not in ('-4', '-6', '-d')]
        if rest[:1] == ['-j'] and not self.json:
            return 1, 'ip: invalid option -- j'
        if rest[:3] == ['-o', 'addr', 'show']:
            lines = []
            for item in self.links.values():
                for entry in item['addresses']:
                    words = ['brd 192.0.2.255'] if entry['family'] == 'inet' else []
                    words += ['scope', entry['scope']] + [word for word in ('secondary', 'dynamic') if entry.get(word)]
                    lines.append('%d: %s    %s %s/%d %s %s\\       valid_lft forever preferred_lft forever' % (
                        item['index'], item['name'], entry['family'], entry['local'], entry['prefixlen'], ' '.join(words), item['name']))
            return 0, '\n'.join(lines) + '\n'
        if rest[:2] in (['route', 'show'], ['route', 'get']):
            if rest[1] == 'get':
                found = self.lookup(rest[2])
                listed = [dict(found, dst=rest[2])] if found else []
                if not found:
                    return 2, 'ip: RTNETLINK answers: Network is unreachable'
            else:
                listed = self.routes[family]
            lines = []
            for route in listed:
                words = [route['dst']] + (['via', route['gateway']] if 'gateway' in route else []) + ['dev', route['dev']]
                for key, word in (('protocol', 'proto'), ('scope', 'scope'), ('prefsrc', 'src'), ('metric', 'metric')):
                    if key in route and rest[1] == 'show':
                        words += [word, str(route[key])]
                lines.append(' '.join(words) + (' src 192.0.2.10 uid 0 \n    cache ' if rest[1] == 'get' else ' '))
            return 0, '\n'.join(lines) + '\n'
        if rest[:1] == ['-j']:
            if rest[1:3] == ['addr', 'show']:
                listed = []
                for item in self.links.values():
                    entry = {'ifindex': item['index'], 'ifname': item['name'], 'flags': (['UP'] if item['up'] else []) + (['LOWER_UP'] if item['carrier'] and item['up'] else []),
                             'mtu': item['mtu'], 'link_type': item['type'], 'address': item['mac'], 'min_mtu': 68, 'max_mtu': 9000,
                             'addr_info': item['addresses']}
                    if item['kind']:
                        entry['linkinfo'] = {'info_kind': item['kind']}
                    if item['master']:
                        entry['master'] = item['master']
                    if item['parent']:
                        entry['link'] = item['parent']
                    listed.append(entry)
                return 0, json.dumps(listed)
            if rest[1:3] == ['route', 'show']:
                return 0, json.dumps(self.routes[family])
            if rest[1:3] == ['route', 'get']:
                route = self.lookup(rest[3])
                if not route:
                    return 2, ''
                answer = {'dst': rest[3], 'dev': route['dev'], 'prefsrc': '192.0.2.10', 'flags': [], 'uid': 0, 'cache': []}
                if 'gateway' in route:
                    answer['gateway'] = route['gateway']
                return 0, json.dumps([answer])
            return 1, ''
        name = rest[rest.index('dev') + 1]
        item = self.links[name]
        if rest[:2] == ['addr', 'add']:
            value = ipaddress.ip_interface(rest[2])
            if any(entry['local'] == str(value.ip) for entry in item['addresses']):
                return 2, 'RTNETLINK answers: File exists'
            same = any(ipaddress.ip_interface('%s/%d' % (entry['local'], entry['prefixlen'])).network == value.network for entry in item['addresses'])
            item['addresses'].append(address(rest[2], **({'secondary': True} if same and value.version == 4 else {})))
        elif rest[:2] == ['addr', 'del']:
            value = ipaddress.ip_interface(rest[2])
            found = next((entry for entry in item['addresses'] if entry['local'] == str(value.ip) and entry['prefixlen'] == value.network.prefixlen), None)
            if not found:
                return 2, 'RTNETLINK answers: Cannot assign requested address'
            item['addresses'].remove(found)
            if value.version == 4 and not found.get('secondary') and (self.root / 'proc/sys/net/ipv4/conf/all/promote_secondaries').read_text().strip() != '1':
                item['addresses'] = [entry for entry in item['addresses'] if not (entry.get('secondary') and ipaddress.ip_address(entry['local']) in value.network)]
            self.routes[value.version] = [route for route in self.routes[value.version]
                                          if route['dev'] != name or 'gateway' not in route or self.onlink(name, route['gateway'])]
        elif rest[:2] == ['link', 'set']:
            if 'mtu' in rest:
                item['mtu'] = int(rest[rest.index('mtu') + 1])
            elif 'down' in rest:
                item['up'] = False
                item['addresses'] = [entry for entry in item['addresses'] if entry['family'] == 'inet']
                for version in (4, 6):
                    self.routes[version] = [route for route in self.routes[version] if route['dev'] != name]
            else:
                item['up'] = True
        elif rest[:1] == ['route']:
            verb, route = rest[1], {'dst': rest[2], 'dev': name}
            for key, word in (('gateway', 'via'), ('metric', 'metric'), ('protocol', 'proto')):
                if word in rest:
                    route[key] = int(rest[rest.index(word) + 1]) if key == 'metric' else rest[rest.index(word) + 1]
            same = [known for known in self.routes[family] if known['dst'] == route['dst'] and known.get('metric', 0) == route.get('metric', 0)]
            if verb == 'del':
                match = [known for known in same if known['dev'] == name and known.get('gateway') == route.get('gateway')]
                if not match:
                    return 2, 'RTNETLINK answers: No such process'
                self.routes[family].remove(match[0])
            else:
                if not item['up'] or ('gateway' in route and not self.onlink(name, route['gateway'])):
                    return 2, 'Error: Nexthop has invalid gateway.'
                if same and verb == 'add':
                    return 2, 'RTNETLINK answers: File exists'
                for known in same:
                    self.routes[family].remove(known)
                self.routes[family].append(route)
        self.connected()
        return 0, ''

    def nmcli(self, rest):
        if rest[:5] == ['-t', '-f', 'RUNNING', 'general', 'status']:
            return 0, 'running\n'
        if rest[:5] == ['-t', '-f', 'DEVICE,TYPE,STATE,CON-UUID', 'device', 'status']:
            return 0, ''.join('%s:%s:%s:%s\n' % (name, kind, state, uuid) for name, (kind, state, uuid) in self.manager.items())
        if rest[:5] == ['-t', '-f', 'UUID,FILENAME', 'connection', 'show']:
            return 0, ''.join('%s:%s\n' % (uuid, profile['file']) for uuid, profile in self.profiles.items())
        if rest[:2] == ['-t', '-f'] and rest[3:5] == ['connection', 'show']:
            if rest[5] not in self.profiles:
                return 10, 'Error: no such connection profile.'
            profile = self.profiles[rest[5]]
            return 0, ''.join('%s:%s\n' % (name, profile.get(name, '').replace(':', '\\:')) for name in rest[2].split(','))
        if rest[:2] == ['connection', 'modify']:
            profile, words = self.profiles[rest[2]], rest[3:]
            if len(words) % 2:
                raise ValueError('nmcli connection modify needs name and value pairs')
            for name, value in zip(words[::2], words[1::2]):
                if name[0] in '+-':
                    held = [word for word in profile.get(name[1:], '').split(',') if word]
                    if name[0] == '-' and value not in held:
                        return 10, 'Error: failed to remove a value'
                    held = held + [value] if name[0] == '+' else [word for word in held if word != value]
                    profile[name[1:]] = ','.join(held)
                elif name.endswith('.dns'):
                    profile[name] = ','.join(value.split())
                else:
                    profile[name] = value
            return 0, ''
        if rest[:2] == ['device', 'reapply']:
            return 0, ''
        return 1, ''

    def run(self, arguments, data=None, timeout=20):
        tool, rest = os.path.basename(arguments[0]), list(arguments[1:])
        self.calls.append([tool] + rest)
        if tool in self.refuse or tuple(rest[:2]) in self.refuse or tuple(rest[:3]) in self.refuse:
            return 1, b'', (tool + ': refused by fixture').encode()
        if tool == 'ip':
            code, text = self.ip(rest)
            self.publish()
        elif tool == 'nmcli':
            code, text = self.nmcli(rest)
        elif tool == 'netplan':
            code, text = self.netplan_tool(rest)
        elif tool == 'resolvectl':
            code, text = 0, self.resolved
        elif tool in ('hostnamectl', 'hostname'):
            if self.renames:
                (self.root / 'proc/sys/kernel/hostname').write_text(rest[-1] + '\n')
            if tool == 'hostnamectl' and self.renames:
                (self.root / 'etc/hostname').write_text(rest[-1] + '\n')
            code, text = 0, ''
        elif tool == 'ping':
            code, text = 0, self.pings
        elif tool == 'cp':
            shutil.copyfile(rest[0], rest[1])
            code, text = 0, ''
        elif tool == 'sh':
            self.fire()
            code, text = 0, ''
        elif tool == 'rm':
            pathlib.Path(rest[-1]).unlink(missing_ok=True)
            code, text = 0, ''
        else:
            code, text = 0, ''
        return code, (text if code == 0 else '').encode(), (text if code else '').encode()

    def state(self, login=LOGIN):
        state = self.network(login).state()
        return state, {card['name']: card for card in state['cards']}

    def apply(self, action, login=LOGIN):
        network = self.network(login)
        return network.apply({'snapshot': network.state()['snapshot'], 'action': action})

    def refused(self, case, action, message, login=LOGIN):
        with case.assertRaises(REMOTE.Error) as caught:
            self.apply(action, login)
        case.assertEqual(str(caught.exception), message)
        return caught.exception

    def fire(self):
        folder = self.root / REMOTE.STATE_DIRECTORY
        lines = (folder / 'guard.sh').read_text().split('\n')
        (folder / 'guard').unlink(missing_ok=True)
        (folder / 'guard-undone').write_text('1\n')
        for line in lines[5:]:
            words = shlex.split(line)
            if words and words[0].startswith('/'):
                self.run(words[:words.index('>/dev/null')])

    def texts(self, name):
        return [entry['address'] for entry in self.state()[1][name]['addresses']]

    def commands(self, tool='ip'):
        return [' '.join(call[1:]) for call in self.calls if call[0] == tool and '-j' not in call and '-t' not in call]

class ServerNetworkRemoteTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.server = Server(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def test_lists_every_card_with_its_addresses_and_what_can_be_done(self):
        state, cards = self.server.state()
        self.assertEqual(list(cards), ['lo', 'eth0', 'eth1', 'eth2', 'br0', 'eth3', 'wg0', 'veth1', 'eth0.10'])
        self.assertTrue(state['editable'])
        self.assertEqual(state['session'], {'card': 'eth0', 'address': '192.0.2.10', 'client': '198.51.100.7'})
        self.assertEqual(len(state['snapshot']), 64)
        self.assertEqual((state['guard'], state['undone'], state['reason']), (0, False, ''))
        eth0 = cards['eth0']
        self.assertEqual((eth0['kind'], eth0['physical'], eth0['enabled'], eth0['carrier'], eth0['mac'], eth0['mtu'], eth0['speed'], eth0['driver']),
                         ('', True, True, True, '52:54:00:00:00:02', 1500, 1000, 'virtio_net'))
        self.assertEqual([(entry['address'], entry['family'], entry['session'], entry['removable']) for entry in eth0['addresses']],
                         [('192.0.2.10/24', 4, True, False), ('192.0.2.11/24', 4, False, True), ('2001:db8:1::10/64', 6, False, True),
                          ('fe80::1/64', 6, False, False)])
        self.assertEqual(eth0['gateways'], [{'family': 4, 'gateway': '192.0.2.1', 'metric': 100, 'protocol': 'static', 'session': True},
                                             {'family': 6, 'gateway': 'fe80::ff', 'metric': 1024, 'protocol': 'ra', 'session': False}])
        self.assertTrue(eth0['protected'])
        self.assertEqual(eth0['actions'], ['address', 'route'])
        self.assertEqual(cards['eth1']['actions'], ['down', 'address', 'mtu', 'gateway4', 'route'])
        self.assertEqual(cards['eth2']['actions'], ['up', 'address', 'mtu'])
        self.assertEqual(cards['br0']['actions'], ['down', 'address', 'mtu', 'gateway4', 'route'])
        self.assertEqual((cards['br0']['kind'], cards['br0']['lower'], cards['eth3']['master']), ('bridge', ['eth3'], 'br0'))
        self.assertEqual(cards['eth3']['actions'], ['down'])
        self.assertEqual(cards['eth0.10']['actions'], ['down', 'address', 'mtu', 'gateway4', 'route'])
        self.assertEqual((cards['eth0.10']['kind'], cards['eth0.10']['lower'], cards['eth0.10']['protected']), ('vlan', ['eth0'], False))
        for name in ('lo', 'wg0', 'veth1'):
            self.assertEqual(cards[name]['actions'], [], name)
            self.assertFalse(any(entry['removable'] for entry in cards[name]['addresses']), name)
        self.assertEqual((cards['lo']['kind'], cards['wg0']['kind'], cards['veth1']['kind']), ('loopback', 'wireguard', 'veth'))
        self.assertEqual([(entry['dynamic'], entry['removable']) for entry in cards['eth1']['addresses']], [(True, False)])
        self.assertEqual({card['manager'] for card in cards.values()}, {''})
        self.assertFalse(any(card['persist'] for card in cards.values()))
        self.assertFalse(any(key in card for card in cards.values() for key in ('uuid', 'index', 'nm_type', 'plan')))
        self.assertEqual((eth0['rx'], eth0['tx'], eth0['routes'], cards['eth1']['routes']), (2000, 20, [], ['10.50.0.0/16 via 10.20.0.1']))
        self.assertEqual(self.server.commands(), [])

    def test_the_card_below_the_connection_is_protected_too(self):
        self.server.links['eth0']['addresses'] = [address('fe80::1/64')]
        self.server.links['eth0.10']['addresses'] = [address('192.0.2.10/24')]
        self.server.connected()
        state, cards = self.server.state()
        self.assertEqual(state['session']['card'], 'eth0.10')
        self.assertTrue(cards['eth0.10']['protected'] and cards['eth0']['protected'])
        self.assertNotIn('down', cards['eth0']['actions'])
        self.assertNotIn('mtu', cards['eth0']['actions'])
        self.server.refused(self, {'kind': 'link', 'card': 'eth0', 'enable': False}, BLOCKED)

    def test_without_a_known_connection_nothing_can_be_changed(self):
        for login in (dict(LOGIN, client='', server='', session=''), dict(LOGIN, server='203.0.113.9'), dict(LOGIN, client='203.0.113.200')):
            if login['client'] == '203.0.113.200':
                self.server.routes[4] = [route for route in self.server.routes[4] if route['dst'] != 'default']
            state, cards = self.server.state(login)
            self.assertFalse(state['editable'])
            self.assertEqual(state['reason'], UNKNOWN_SESSION)
            self.assertEqual(state['session'], {})
            self.assertTrue(all(card['actions'] == [] and not any(entry['removable'] for entry in card['addresses']) for card in cards.values()))
            self.assertFalse(state['dns']['editable'])
            self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'}, BLOCKED, login)
        self.assertEqual(self.server.commands(), [])

    def test_adds_an_address_and_waits_for_a_new_connection(self):
        state = self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        ip = str(self.server.root / 'bin/ip')
        self.assertEqual(self.server.commands(), ['-4 addr add 10.20.0.9/24 brd + dev eth1'])
        self.assertEqual((state['guard'], state['undone'], state['editable']), (60, False, False))
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '10.20.0.9/24'])
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        self.assertEqual(oct(folder.stat().st_mode & 0o777), '0o700')
        marker = (folder / 'guard').read_text()
        self.assertTrue(marker.endswith('-' + LOGIN['session']))
        self.assertEqual(self.server.spawned, [[str(self.server.root / 'bin/sh'), str(folder / 'guard.sh'), str(folder / 'guard'), marker, '60']])
        undo = shlex.join([ip, '-4', 'addr', 'del', '10.20.0.9/24', 'dev', 'eth1']) + ' >/dev/null 2>&1'
        self.assertEqual((folder / 'guard.sh').read_text().split('\n'),
                         ['echo 1 >"$1-started"', 'sleep "$3"', '[ "$(cat "$1" 2>/dev/null)" = "$2" ] || exit 0', 'rm -f "$1"', 'd0=0',
                          undo + ' && d0=1', 'sleep 3', undo + ' && d0=1', 'r=ok', '[ "$d0" = 1 ] || r=partial', 'echo "$r" >"$1-undone"', 'exit 0', ''])
        script = (folder / 'guard.sh').read_text().replace(shlex.quote(ip), 'false').replace(ip, 'false')
        with tempfile.TemporaryDirectory() as scratch:
            mark = os.path.join(scratch, 'guard')
            with open(mark, 'w') as handle:
                handle.write('x')
            subprocess.run(['sh', '-c', script.replace('sleep 3', ':'), 'guard.sh', mark, 'x', '0'], check=True)
            self.assertEqual(pathlib.Path(mark + '-undone').read_text(), 'partial\n')
            with open(mark, 'w') as handle:
                handle.write('x')
            subprocess.run(['sh', '-c', script.replace('sleep 3', ':').replace('false', 'true'), 'guard.sh', mark, 'x', '0'], check=True)
            self.assertEqual(pathlib.Path(mark + '-undone').read_text(), 'ok\n')
        self.assertTrue(all(card['actions'] == [] for card in state['cards']))
        self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.10/24'}, WAITING)
        same = self.server.network().confirm()
        self.assertEqual((same['guard'], same.get('confirmed')), (60, None))
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['guard'], kept['undone'], kept['confirmed'], kept['saved'], kept['editable']), (0, False, True, None, True))
        self.assertFalse((folder / 'guard').exists() or (folder / 'pending').exists())
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '10.20.0.9/24'])
        self.assertEqual(self.server.commands(), ['-4 addr add 10.20.0.9/24 brd + dev eth1'])

    def test_the_server_undoes_a_change_nobody_confirmed(self):
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '2001:db8:2::5/64'})
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '2001:db8:2::5/64'])
        self.server.fire()
        self.assertEqual(self.server.commands(), ['-6 addr add 2001:db8:2::5/64 dev eth1', '-6 addr del 2001:db8:2::5/64 dev eth1',
                                                  '-6 addr del 2001:db8:2::5/64 dev eth1'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24'])
        previous = self.server.network(OTHER).inspect({'op': 'inspect', 'background': True})
        self.assertTrue(previous['undone'])
        late = self.server.network(OTHER).confirm()
        self.assertEqual((late['guard'], late['undone'], late.get('confirmed')), (0, True, None))
        self.assertEqual((self.server.state()[0]['undone'], self.server.state()[0]['editable']), (False, True))

    def test_a_timer_that_was_killed_does_not_block_the_window_for_good(self):
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        marker = self.server.root / REMOTE.STATE_DIRECTORY / 'guard'
        old = marker.stat().st_mtime - 170
        os.utime(marker, (old, old))
        self.assertEqual((self.server.state()[0]['guard'], self.server.state()[0]['editable']), (60, False))
        old -= 30
        os.utime(marker, (old, old))
        self.server.calls.clear()
        state = self.server.state()[0]
        self.assertEqual([call[0] for call in self.server.calls if call[0] == 'sh'], ['sh'])
        self.assertEqual(self.server.calls[[call[0] for call in self.server.calls].index('sh')][-1], '0')
        self.assertEqual((state['guard'], state['undone'], state['editable']), (0, True, True))
        self.assertEqual([entry['address'] for card in state['cards'] if card['name'] == 'eth1' for entry in card['addresses']], ['10.20.0.5/24'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24'])
        self.assertFalse(marker.exists() or (marker.parent / 'pending').exists())

    def test_refuses_addresses_that_cannot_work(self):
        for text in ('10.20.0.9', '10.20.0.9/0', '10.20.0.0/24', '10.20.0.255/24', '127.0.0.5/8', '224.0.0.5/24', '169.254.1.5/16', 'fe80::5/64',
                     '0.0.0.0/8', '::/64', '250.0.0.1/8', 'eth1', '10.20.0.9/24 dev lo', '10.20.0.9/33', '198.51.100.7/24', '10.20.0.1/24', 7, None):
            self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': text}, BAD_ADDRESS)
        for text in ('10.20.0.5/24', '192.0.2.10/32', '2001:db8:1::10/128', '172.16.0.1/16'):
            self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': text}, USED_ADDRESS)
        for name in ('eth3', 'lo', 'wg0', 'veth1'):
            self.server.refused(self, {'kind': 'address_add', 'card': name, 'address': '10.20.0.9/24'}, BLOCKED)
        self.server.refused(self, {'kind': 'address_add', 'card': 'eth9', 'address': '10.20.0.9/24'}, INVALID)
        self.server.refused(self, {'kind': 'restart', 'card': 'eth1'}, INVALID)
        self.assertEqual(self.server.commands(), [])
        self.assertFalse((self.server.root / REMOTE.STATE_DIRECTORY / 'guard').exists())
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '2001:0db8:0002:0000::0005/64'})
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '2001:db8:2::5/64'])

    def test_a_change_that_moves_the_route_of_the_connection_is_undone_at_once(self):
        error = self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '198.51.100.1/24'}, WOULD_CUT)
        self.assertEqual(error.code, 'blocked')
        self.assertEqual(self.server.commands(), ['-4 addr add 198.51.100.1/24 brd + dev eth1', '-4 addr del 198.51.100.1/24 dev eth1'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24'])
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        self.assertFalse((folder / 'guard').exists() or (folder / 'pending').exists())
        self.assertTrue(self.server.state()[0]['editable'])

    def test_a_failed_direct_undo_keeps_the_timer(self):
        self.server.refuse.add(('-4', 'addr', 'del'))
        error = self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '198.51.100.1/24'},
                                    'The server operation could not be completed safely.')
        self.assertEqual(error.code, 'uncertain')
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '198.51.100.1/24'])
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        self.assertTrue((folder / 'guard').exists() and (folder / 'pending').exists())
        self.assertEqual(self.server.state()[0]['guard'], REMOTE.GUARD_SECONDS)
        self.server.refuse.clear()
        self.server.fire()
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24'])

    def test_a_command_the_server_refuses_leaves_nothing_behind(self):
        self.server.refuse.add('ip')
        with self.assertRaises(REMOTE.Error):
            self.server.state()
        self.server.refuse.clear()
        self.server.refuse.add(('-4', 'addr'))
        error = self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'}, 'The server did not accept the change.')
        self.assertEqual((error.code, error.detail), ('refused', 'ip: refused by fixture'))
        self.assertFalse((self.server.root / REMOTE.STATE_DIRECTORY / 'guard').exists())
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24'])

    def test_removes_an_address_but_never_one_that_is_needed(self):
        self.server.refused(self, {'kind': 'address_remove', 'card': 'eth0', 'address': '192.0.2.10/24'}, BLOCKED)
        self.server.refused(self, {'kind': 'address_remove', 'card': 'eth1', 'address': '10.20.0.5/24'}, BLOCKED)
        self.server.refused(self, {'kind': 'address_remove', 'card': 'eth0', 'address': 'fe80::1/64'}, BLOCKED)
        self.server.refused(self, {'kind': 'address_remove', 'card': 'eth0', 'address': '192.0.2.99/24'}, INVALID)
        self.server.refused(self, {'kind': 'address_remove', 'card': 'lo', 'address': '127.0.0.1/8'}, BLOCKED)
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        entry = self.server.state()[1]['eth1']['addresses'][0]
        self.assertEqual((entry['needed'], entry['removable']), (True, False))
        self.server.refused(self, {'kind': 'address_remove', 'card': 'eth1', 'address': '10.20.0.5/24'}, NEEDED)
        self.server.links['eth1']['addresses'].append(address('10.20.0.6/24', secondary=True))
        self.assertEqual([(entry['needed'], entry['removable']) for entry in self.server.state()[1]['eth1']['addresses']], [(True, False), (False, True)])
        (self.server.root / 'proc/sys/net/ipv4/conf/eth1/promote_secondaries').write_text('1\n')
        self.assertEqual([(entry['needed'], entry['removable']) for entry in self.server.state()[1]['eth1']['addresses']], [(False, True), (False, True)])
        self.assertEqual(self.server.commands(), [])
        state = self.server.apply({'kind': 'address_remove', 'card': 'eth0', 'address': '192.0.2.11/24'})
        self.assertEqual(state['guard'], 60)
        self.assertEqual(self.server.commands(), ['-4 addr del 192.0.2.11/24 dev eth0'])
        self.assertEqual(self.server.texts('eth0'), ['192.0.2.10/24', '2001:db8:1::10/64', 'fe80::1/64'])
        self.server.fire()
        self.assertEqual(self.server.commands()[1], '-4 addr add 192.0.2.11/24 brd + dev eth0')
        self.assertEqual(sorted(self.server.texts('eth0')), sorted(['192.0.2.10/24', '2001:db8:1::10/64', 'fe80::1/64', '192.0.2.11/24']))

    def test_turns_a_card_off_and_on_and_puts_back_what_that_took_away(self):
        self.server.refused(self, {'kind': 'link', 'card': 'eth0', 'enable': False}, BLOCKED)
        self.server.refused(self, {'kind': 'link', 'card': 'eth1', 'enable': True}, BLOCKED)
        self.server.refused(self, {'kind': 'link', 'card': 'eth2', 'enable': False}, BLOCKED)
        self.server.refused(self, {'kind': 'link', 'card': 'eth1', 'enable': 'no'}, BLOCKED)
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24'), address('2001:db8:2::5/64'), address('fe80::2/64')]
        self.server.connected()
        state = self.server.apply({'kind': 'link', 'card': 'eth1', 'enable': False})
        self.assertEqual(self.server.commands(), ['link set dev eth1 down'])
        cards = {card['name']: card for card in state['cards']}
        self.assertFalse(cards['eth1']['enabled'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24'])
        self.assertFalse(any(route['dev'] == 'eth1' for route in self.server.routes[4]))
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        saved = json.loads((folder / 'link-eth1').read_text())
        self.assertEqual(saved, [['', '-6', 'addr', 'add', '2001:db8:2::5/64', 'dev', 'eth1'],
                                 ['', '-4', 'route', 'add', '10.50.0.0/16', 'via', '10.20.0.1', 'dev', 'eth1', 'proto', 'static']])
        script = (folder / 'guard.sh').read_text()
        for words in ('link set dev eth1 up', '-6 addr add 2001:db8:2::5/64 dev eth1', '-4 route add 10.50.0.0/16 via 10.20.0.1 dev eth1 proto static',
                      'rm -f ' + str(folder / 'link-eth1')):
            self.assertIn(words + ' >/dev/null', script.replace("'", ''))
        self.assertTrue(self.server.network(OTHER).confirm()['confirmed'])
        self.assertEqual(self.server.state()[1]['eth1']['actions'], ['up', 'address', 'mtu'])
        self.server.calls.clear()
        self.server.apply({'kind': 'link', 'card': 'eth1', 'enable': True})
        self.assertEqual(self.server.commands(), ['link set dev eth1 up', '-6 addr add 2001:db8:2::5/64 dev eth1',
                                                  '-4 route add 10.50.0.0/16 via 10.20.0.1 dev eth1 proto static'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '2001:db8:2::5/64'])
        self.assertTrue(any(route['dst'] == '10.50.0.0/16' and route['dev'] == 'eth1' for route in self.server.routes[4]))
        self.assertFalse((folder / 'link-eth1').exists())
        self.assertIn('link set dev eth1 down >/dev/null', (folder / 'guard.sh').read_text().replace("'", ''))

    def test_an_undone_turn_off_brings_everything_back(self):
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24'), address('2001:db8:2::5/64')]
        self.server.connected()
        before = json.dumps(self.server.routes, sort_keys=True)
        self.server.apply({'kind': 'link', 'card': 'eth1', 'enable': False})
        self.server.fire()
        self.assertTrue(self.server.links['eth1']['up'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '2001:db8:2::5/64'])
        self.assertEqual(sorted(json.dumps(route, sort_keys=True) for route in self.server.routes[4]),
                         sorted(json.dumps(route, sort_keys=True) for route in json.loads(before)['4']))
        self.assertFalse((self.server.root / REMOTE.STATE_DIRECTORY / 'link-eth1').exists())

    def test_a_card_with_a_network_service_is_not_restored_by_nito(self):
        links = self.server.root / 'run/systemd/netif/links'
        links.mkdir(parents=True)
        (links / '3').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n')
        (links / '5').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/br0.network\n')
        (links / '4').write_text('ADMIN_STATE=unmanaged\nNETWORK_FILE=/etc/systemd/network/x.network\n')
        (self.server.root / 'etc/network').mkdir()
        (self.server.root / 'etc/network/interfaces').write_text('auto lo\niface lo inet loopback\n  iface eth2 inet static\n')
        cards = self.server.state()[1]
        self.assertEqual([cards[name]['manager'] for name in ('eth0', 'eth1', 'eth2', 'br0')], ['', 'netplan', 'ifupdown', 'systemd-networkd'])
        self.assertFalse(any(card['persist'] for card in cards.values()))
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        self.server.apply({'kind': 'link', 'card': 'eth1', 'enable': False})
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        self.assertFalse((folder / 'link-eth1').exists())
        self.assertEqual((folder / 'guard.sh').read_text().count('route add'), 0)

    def test_only_trusted_lines_are_put_back(self):
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        folder.mkdir(mode=0o700)
        (folder / 'link-eth2').write_text(json.dumps([
            ['', '-4', 'route', 'add', '10.60.0.0/16', 'via', '10.30.0.1', 'dev', 'eth2'], ['', '-4', 'route', 'add', 'default', 'dev', 'eth1'],
            ['', '-4', 'link', 'set', 'dev', 'eth2', 'down'], ['', '-4', 'route', 'add', '10.0.0.0/8;reboot', 'dev', 'eth2'], 'reboot',
            ['', '-6', 'addr', 'add', '2001:db8:3::1/64', 'dev', 'eth2'], ['/bin/rm', '-4', 'route', 'add', '10.61.0.0/16', 'dev', 'eth2']]))
        ip = str(self.server.root / 'bin/ip')
        self.assertEqual(self.server.network().restored('eth2'), [[ip, '-4', 'route', 'add', '10.60.0.0/16', 'via', '10.30.0.1', 'dev', 'eth2'],
                                                                 [ip, '-6', 'addr', 'add', '2001:db8:3::1/64', 'dev', 'eth2'],
                                                                 [ip, '-4', 'route', 'add', '10.61.0.0/16', 'dev', 'eth2']])
        folder.chmod(0o755)
        with self.assertRaises(REMOTE.Error) as caught:
            self.server.state()
        self.assertEqual(caught.exception.code, 'uncertain')

    def test_changes_the_mtu_within_what_the_card_allows(self):
        for size in (67, 9001, '1400', 1400.0, True, None):
            self.server.refused(self, {'kind': 'mtu', 'card': 'eth1', 'mtu': size}, BLOCKED)
        self.server.refused(self, {'kind': 'mtu', 'card': 'eth0', 'mtu': 1400}, BLOCKED)
        self.server.refused(self, {'kind': 'mtu', 'card': 'eth3', 'mtu': 1400}, BLOCKED)
        self.server.links['br0']['addresses'].append(address('2001:db8:5::1/64'))
        self.server.refused(self, {'kind': 'mtu', 'card': 'br0', 'mtu': 1279}, BLOCKED)
        self.assertEqual(self.server.commands(), [])
        cards = self.server.state()[1]
        self.assertEqual((cards['eth1']['min_mtu'], cards['eth1']['max_mtu']), (68, 9000))
        state = self.server.apply({'kind': 'mtu', 'card': 'eth1', 'mtu': 9000})
        self.assertEqual(self.server.commands(), ['link set dev eth1 mtu 9000'])
        self.assertEqual({card['name']: card['mtu'] for card in state['cards']}['eth1'], 9000)
        self.server.fire()
        self.assertEqual(self.server.links['eth1']['mtu'], 1500)

    def test_sets_changes_and_clears_a_gateway(self):
        self.server.refused(self, {'kind': 'gateway', 'card': 'eth0', 'family': 4, 'gateway': '192.0.2.2'}, BLOCKED)
        self.server.refused(self, {'kind': 'gateway', 'card': 'eth0', 'family': 6, 'gateway': 'fe80::fe'}, BLOCKED)
        self.server.refused(self, {'kind': 'gateway', 'card': 'eth1', 'family': 6, 'gateway': 'fe80::fe'}, BLOCKED)
        self.server.refused(self, {'kind': 'gateway', 'card': 'eth1', 'family': 5, 'gateway': '10.20.0.1'}, BLOCKED)
        self.server.refused(self, {'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': ''}, INVALID)
        for text in ('10.21.0.1', '10.20.0.5', '192.0.2.10', 'fe80::1', '0.0.0.0', '224.0.0.1', '127.0.0.1', 'router', '10.20.0.1%eth1', '10.20.0.1/24'):
            self.server.refused(self, {'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': text}, BAD_GATEWAY)
        self.assertEqual(self.server.commands(), [])
        state = self.server.apply({'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': '10.20.0.254'})
        self.assertEqual(self.server.commands(), ['-4 route add default via 10.20.0.254 dev eth1 metric 200 proto static'])
        cards = {card['name']: card for card in state['cards']}
        self.assertEqual(cards['eth1']['gateways'], [{'family': 4, 'gateway': '10.20.0.254', 'metric': 200, 'protocol': 'static', 'session': False}])
        self.assertIn('-4 route del default via 10.20.0.254 dev eth1 metric 200 >/dev/null', (self.server.root / REMOTE.STATE_DIRECTORY / 'guard.sh').read_text().replace("'", ''))
        self.assertTrue(self.server.network(OTHER).confirm()['confirmed'])
        self.server.calls.clear()
        self.server.apply({'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': '10.20.0.1'})
        self.assertEqual(self.server.commands(), ['-4 route replace default via 10.20.0.1 dev eth1 metric 200 proto static'])
        self.assertEqual([route['gateway'] for route in self.server.routes[4] if route['dst'] == 'default'], ['192.0.2.1', '10.20.0.1'])
        self.server.fire()
        self.assertEqual([route['gateway'] for route in self.server.routes[4] if route['dst'] == 'default'], ['192.0.2.1', '10.20.0.254'])
        self.server.network(OTHER).confirm()
        self.server.calls.clear()
        self.server.apply({'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': ''})
        self.assertEqual(self.server.commands(), ['-4 route del default via 10.20.0.254 dev eth1 metric 200'])
        self.assertEqual([route['gateway'] for route in self.server.routes[4] if route['dst'] == 'default'], ['192.0.2.1'])
        self.server.fire()
        self.assertEqual([route['gateway'] for route in self.server.routes[4] if route['dst'] == 'default'], ['192.0.2.1', '10.20.0.254'])

    def test_a_client_in_the_same_network_leaves_the_gateway_free(self):
        login = dict(LOGIN, client='192.0.2.77')
        state, cards = self.server.state(login)
        self.assertEqual(cards['eth0']['gateways'][0]['session'], False)
        self.assertEqual(cards['eth0']['actions'], ['address', 'gateway4', 'route'])
        self.server.apply({'kind': 'gateway', 'card': 'eth0', 'family': 4, 'gateway': '192.0.2.2'}, login)
        self.assertEqual(self.server.commands(), ['-4 route replace default via 192.0.2.2 dev eth0 metric 100 proto static'])

    def test_a_first_ipv6_gateway_may_be_a_link_local_address(self):
        self.server.routes[6] = []
        self.server.links['br0']['addresses'].append(address('2001:db8:5::1/64'))
        self.server.connected()
        self.assertIn('gateway6', self.server.state()[1]['br0']['actions'])
        self.server.refused(self, {'kind': 'gateway', 'card': 'br0', 'family': 6, 'gateway': '2001:db8:6::1'}, BAD_GATEWAY)
        self.server.apply({'kind': 'gateway', 'card': 'br0', 'family': 6, 'gateway': 'fe80::fe'})
        self.assertEqual(self.server.commands(), ['-6 route add default via fe80::fe dev br0 proto static'])

    def test_a_stale_window_changes_nothing(self):
        network = self.server.network()
        snapshot = network.state()['snapshot']
        self.server.links['eth1']['mtu'] = 1400
        with self.assertRaises(REMOTE.Error) as caught:
            self.server.network().apply({'snapshot': snapshot, 'action': {'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'}})
        self.assertEqual((str(caught.exception), caught.exception.code), (CHANGED, 'changed'))
        for request in ({'snapshot': snapshot}, {'action': {'kind': 'mtu'}}, {'snapshot': 7, 'action': {}}):
            with self.assertRaises(REMOTE.Error) as caught:
                self.server.network().apply(request)
            self.assertEqual(caught.exception.code, 'invalid')
        self.assertEqual(self.server.commands(), [])
        first = self.server.state()[0]['snapshot']
        self.server.links['eth1']['carrier'] = False
        self.assertEqual(self.server.state()[0]['snapshot'], first)

    def test_networkmanager_keeps_a_confirmed_change_after_a_restart(self):
        self.server.networkmanager()
        state, cards = self.server.state()
        self.assertEqual([(cards[name]['manager'], cards[name]['persist']) for name in ('lo', 'eth0', 'eth1', 'eth2', 'br0', 'eth3')],
                         [('', []), ('NetworkManager', ['address', 'gateway', 'mtu', 'route']), ('NetworkManager', []), ('NetworkManager', []), ('NetworkManager', []), ('', [])])
        self.server.apply({'kind': 'address_add', 'card': 'eth0', 'address': '192.0.2.12/24'})
        self.assertEqual(self.server.commands('nmcli'), [])
        self.assertEqual(self.server.profiles[ETH0]['ipv4.addresses'], '192.0.2.10/24,192.0.2.11/24')
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['confirmed'], kept['saved']), (True, True))
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s +ipv4.addresses 192.0.2.12/24' % ETH0])
        self.assertEqual(self.server.profiles[ETH0]['ipv4.addresses'], '192.0.2.10/24,192.0.2.11/24,192.0.2.12/24')
        self.server.calls.clear()
        self.server.apply({'kind': 'address_remove', 'card': 'eth0', 'address': '192.0.2.11/24'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s -ipv4.addresses 192.0.2.11/24' % ETH0])
        self.server.calls.clear()
        self.server.apply({'kind': 'address_add', 'card': 'eth0', 'address': '2001:db8:1::11/64'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s +ipv6.addresses 2001:db8:1::11/64' % ETH0])
        self.server.links['eth0']['addresses'].append(address('192.0.2.40/24', secondary=True))
        self.server.calls.clear()
        self.server.apply({'kind': 'address_remove', 'card': 'eth0', 'address': '192.0.2.40/24'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), [])
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        self.assertIsNone(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), [])

    def test_networkmanager_keeps_gateway_and_mtu(self):
        self.server.networkmanager()
        self.server.manager['eth1'] = ('ethernet', 'connected', ETH1)
        self.server.profiles[ETH1]['file'] = '/etc/NetworkManager/system-connections/eth1.nmconnection'
        self.server.apply({'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': '10.20.0.254'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s ipv4.gateway 10.20.0.254' % ETH1])
        self.server.calls.clear()
        self.server.apply({'kind': 'gateway', 'card': 'eth1', 'family': 4, 'gateway': ''})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s ipv4.gateway ' % ETH1])
        self.server.calls.clear()
        self.server.apply({'kind': 'mtu', 'card': 'eth1', 'mtu': 1400})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s 802-3-ethernet.mtu 1400' % ETH1])
        self.server.calls.clear()
        self.server.apply({'kind': 'link', 'card': 'eth1', 'enable': False})
        self.assertIsNone(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), [])

    def test_a_change_that_cannot_be_written_is_reported(self):
        self.server.networkmanager()
        self.server.apply({'kind': 'address_add', 'card': 'eth0', 'address': '192.0.2.12/24'})
        self.server.refuse.add(('connection', 'modify'))
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['confirmed'], kept['saved'], kept['guard']), (True, False, 0))
        self.assertIn('192.0.2.12/24', self.server.texts('eth0'))
        self.server.refuse.clear()
        self.server.apply({'kind': 'address_add', 'card': 'eth0', 'address': '192.0.2.13/24'})
        self.server.manager['eth0'] = ('ethernet', 'connected', '33333333-3333-4333-8333-333333333333')
        self.server.profiles['33333333-3333-4333-8333-333333333333'] = dict(self.server.profiles[ETH0])
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.server.manager['eth0'] = ('bridge', 'connected', ETH0)
        self.server.manager['eth1'] = ('bridge', 'connected', ETH1)
        self.server.profiles[ETH1]['file'] = '/etc/NetworkManager/system-connections/eth1.nmconnection'
        self.assertEqual(self.server.state()[1]['eth1']['persist'], ['address', 'gateway', 'route'])
        self.server.apply({'kind': 'mtu', 'card': 'eth1', 'mtu': 1400})
        self.assertIsNone(self.server.network(OTHER).confirm()['saved'])
        self.server.profiles.pop(ETH1)
        self.assertEqual(self.server.state()[1]['eth1']['persist'], [])

    def test_shows_the_dns_servers_and_changes_a_plain_file(self):
        dns = self.server.state()[0]['dns']
        self.assertEqual((dns['servers'], dns['search'], dns['limit']), (['192.0.2.53', '192.0.2.54'], ['example.test'], 3))
        self.assertEqual((dns['source'], dns['editable'], dns['automatic']), ('', False, False))
        self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.60']}, BLOCKED)
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        dns = self.server.state()[0]['dns']
        self.assertEqual((dns['source'], dns['editable'], dns['automatic']), ('/etc/resolv.conf', True, False))
        opened, real = [], os.open

        def locked(path, flags, *more, **named):
            if str(path).endswith('etc/resolv.conf') and flags & os.O_WRONLY:
                opened.append(flags)
                raise PermissionError(1, 'Operation not permitted')
            return real(path, flags, *more, **named)
        os.open = locked
        try:
            dns = self.server.state()[0]['dns']
        finally:
            os.open = real
        self.assertEqual((dns['source'], dns['editable'], len(opened)), ('/etc/resolv.conf', False, 1))
        self.assertFalse(opened[0] & (os.O_TRUNC | os.O_CREAT | os.O_APPEND))
        for servers in ([], ['192.0.2.60', '192.0.2.61', '192.0.2.62', '192.0.2.63'], ['192.0.2.60', '192.0.2.60'], ['dns.example'], ['0.0.0.0'],
                        ['fe80::1%eth0'], '192.0.2.60', [7], ['224.0.0.251']):
            self.server.refused(self, {'kind': 'dns', 'servers': servers}, BAD_DNS)
        target = self.server.root / 'etc/resolv.conf'
        before = target.read_text()
        state = self.server.apply({'kind': 'dns', 'servers': ['192.0.2.60', '2001:db8::53']})
        self.assertEqual(target.read_text(), '# office\nsearch example.test\nnameserver 192.0.2.60\nnameserver 2001:db8::53\noptions timeout:2\n')
        self.assertEqual((state['dns']['servers'], state['guard']), (['192.0.2.60', '2001:db8::53'], 60))
        self.assertEqual((self.server.root / REMOTE.STATE_DIRECTORY / 'resolv.conf').read_text(), before)
        self.server.fire()
        self.assertEqual(target.read_text(), before)
        self.server.network(OTHER).confirm()
        self.server.apply({'kind': 'dns', 'servers': ['192.0.2.60']})
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['saved'], kept['dns']['servers']), (True, ['192.0.2.60']))

    def test_a_file_that_a_program_writes_is_not_changed(self):
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        target = self.server.root / 'etc/resolv.conf'
        for text in ('# Generated by NetworkManager\nnameserver 192.0.2.53\n', '# Dynamic resolv.conf(5) file generated by resolvconf(8)\nnameserver 192.0.2.53\n',
                     '; generated by /usr/sbin/dhclient-script\nnameserver 192.0.2.53\n', 'search example.test\n'):
            target.write_text(text)
            self.assertFalse(self.server.state()[0]['dns']['editable'], text)
        target.unlink()
        (self.server.root / 'run/real.conf').write_text('nameserver 192.0.2.53\n')
        target.symlink_to(self.server.root / 'run/real.conf')
        dns = self.server.state()[0]['dns']
        self.assertEqual((dns['servers'], dns['editable']), (['192.0.2.53'], False))

    def test_global_dns(self):
        server = self.server
        server.networkmanager()
        server.profiles[ETH0]['file'] = '/run/NetworkManager/system-connections/eth0.nmconnection'
        resolv = server.root / 'etc/resolv.conf'
        header = '# Generated by NetworkManager\n'
        original = header + 'nameserver 192.0.2.53\n'
        resolv.write_text(original)
        for name in ('busctl', 'NetworkManager'):
            (server.root / 'bin' / name).touch()
        config, writes = ['a{sv}', '0'], []
        run = server.run
        def dbus(args, data=None, timeout=20):
            if args[0].endswith('/NetworkManager'):
                return 0, b'[main]\n', b''
            if not args[0].endswith('/busctl'):
                return run(args, data, timeout)
            self.assertEqual(args[7], 'GlobalDnsConfiguration')
            if args[3] == 'set-property':
                writes.append(args[8:])
                config[:] = args[8:]
                if len(config) > 2:
                    self.assertEqual(config[:10], ['a{sv}','1','domains','a{sv}','1','*','a{sv}','1','servers','as'])
                    resolv.write_text(header + ''.join('nameserver ' + ip + '\n' for ip in config[11:]))
                else:
                    resolv.write_text(original)
            return 0, ' '.join(config).encode(), b''
        server.run = dbus
        dns = server.state()[0]['dns']
        self.assertFalse(dns['editable'])
        self.assertEqual(dns['global'], [])
        change = dict(kind='global_dns', servers=['1.1.1.1','2606:4700:4700::1111'])
        for bad in (['1.1.1.1','1.1.1.1'], ['::'], ['bad'], ['fe80::1%eth0'], ['127.0.0.53'], ['::1'], ['fe80::1'], ['255.255.255.255']):
            server.refused(self, dict(change,servers=bad), BAD_DNS)
        self.assertFalse(writes)
        state = server.apply(change)
        self.assertEqual((state['guard'],state['dns']['global']), (60, change['servers']))
        server.fire()
        self.assertEqual(resolv.read_text(), original)
        server.apply(change)
        self.assertTrue(server.network(OTHER).confirm()['saved'])
        server.apply(dict(change, servers=[]))
        server.network(OTHER).confirm()
        self.assertEqual(resolv.read_text(), original)
        with mock.patch.object(REMOTE.Network,'verify_dns',side_effect=REMOTE.Error('refused')):
            server.refused(self,change,'refused')
        self.assertEqual(resolv.read_text(), original)
        config[:] = ['a{sv}', '1', 'options', 'as', '1', 'rotate']
        server.refused(self,change,BLOCKED)
        resolv.write_text('nameserver 127.0.0.53\n')
        server.refused(self,change,BLOCKED)

    def test_resolved_global_dns(self):
        server = self.server
        root = server.root
        for tool in ('resolvectl','systemctl','install','rm'):
            (root/'bin'/tool).touch()
        (root/'etc/systemd').mkdir()
        stub = root/'run/systemd/resolve/stub-resolv.conf'
        stub.parent.mkdir(parents=True)
        stub.write_text('nameserver 127.0.0.53\n')
        (root/'etc/resolv.conf').unlink()
        (root/'etc/resolv.conf').symlink_to(stub)
        target = root/REMOTE.RESOLVED
        run = server.run
        conflict = False
        restart = []
        def resolver(args, data=None, timeout=20):
            tool = os.path.basename(args[0])
            if tool == 'resolvectl':
                active = target.read_text().split('DNS=')[-1].splitlines()[0] if target.exists() else ''
                address = args[1] == 'dns'
                value = active if address else ('~.' if active else '')
                local = '192.0.2.1' if address else ('~.' if conflict else 'home')
                return 0, ('Global: ' + value + '\nLink 2 (eth0): ' + local + '\n').encode(), b''
            if tool == 'systemctl':
                if args[1] == 'restart':
                    restart.append(args[-1])
            elif tool == 'install':
                self.assertEqual(args[-1], str(target))
                target.parent.mkdir(exist_ok=True)
                shutil.copyfile(args[-2],target)
            elif tool == 'rm':
                self.assertEqual(args[-1], str(target))
                target.unlink(missing_ok=True)
            else:
                return run(args,data,timeout)
            return 0, b'', b''
        server.run = resolver
        self.assertEqual(server.state()[0]['dns']['global'], [])
        conflict = True
        self.assertNotIn('global',server.state()[0]['dns'])
        conflict = False
        setting = dict(kind='global_dns', servers=['1.1.1.1'])
        self.assertEqual(server.apply(setting)['dns']['global'], setting['servers'])
        server.fire()
        self.assertFalse(target.exists())
        server.apply(setting)
        self.assertTrue(server.network(OTHER).confirm()['saved'])
        self.assertEqual(target.read_text(), '[Resolve]\nDNS=1.1.1.1\nDomains=~.\n')
        self.assertEqual(server.apply(dict(kind='global_dns', servers=[]))['dns']['global'], [])
        self.assertTrue(server.network(OTHER).confirm()['saved'])
        self.assertFalse(target.exists())
        self.assertTrue(restart and set(restart) == {'systemd-resolved.service'})
        target.write_text('[Resolve]\nDNS=192.0.2.3\n')
        self.assertNotIn('global',server.state()[0]['dns'])
        target.unlink()
        target.symlink_to(stub)
        self.assertNotIn('global',server.state()[0]['dns'])
        self.assertEqual(stub.read_text(),'nameserver 127.0.0.53\n')

    def test_vpn_dns_with_managed_resolver(self):
        root = self.server.root
        (root / 'etc/resolv.conf').write_text('# generated by resolvconf\nnameserver 192.0.2.53\n')
        self.assertFalse(self.server.state()[0].get('wireguard'))
        (root / 'etc/nito-wireguard').mkdir()
        (root / 'etc/systemd/system').mkdir(parents=True, exist_ok=True)
        (root / 'etc/systemd/system/nito-wireguard.service').touch()
        state = self.server.state()[0]
        self.assertTrue(state['wireguard'])
        self.assertFalse(state['dns']['editable'])
        self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.60']}, BLOCKED)

    def test_shows_what_the_resolver_of_the_server_uses(self):
        (self.server.root / 'bin/resolvectl').write_text('')
        (self.server.root / 'etc/resolv.conf').write_text('nameserver 127.0.0.53\noptions edns0 trust-ad\n')
        self.server.resolved = 'Global: 192.0.2.70\nLink 2 (eth0): 192.0.2.53 2001:db8::53#dns.example\nLink 3 (eth1): 192.0.2.53\nLink 4 (eth2):\n'
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        dns = self.server.state()[0]['dns']
        self.assertEqual((dns['servers'], dns['source'], dns['editable']), (['192.0.2.70', '192.0.2.53', '2001:db8::53'], 'systemd-resolved', False))
        self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.60']}, BLOCKED)

    def test_a_half_done_change_whose_undo_fails_keeps_the_timer(self):
        self.server.networkmanager()
        self.server.refuse.add(('device', 'reapply'))
        real, modifies = self.server.run, []
        def second_modify_fails(arguments, data=None, timeout=20):
            if os.path.basename(arguments[0]) == 'nmcli' and list(arguments[1:3]) == ['connection', 'modify']:
                modifies.append(arguments)
                if len(modifies) == 2:
                    return 1, b'', b'nmcli: refused by fixture'
            return real(arguments, data, timeout)
        self.server.run = second_modify_fails
        error = self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.60']}, 'The server operation could not be completed safely.')
        self.assertEqual(error.code, 'uncertain')
        self.assertEqual((self.server.profiles[ETH0]['ipv4.dns'], self.server.profiles[ETH0]['ipv4.ignore-auto-dns']), ('192.0.2.60', 'yes'))
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        self.assertTrue((folder / 'guard').exists() and (folder / 'pending').exists())
        self.server.run = real
        self.server.refuse.clear()
        self.server.fire()
        self.assertEqual((self.server.profiles[ETH0]['ipv4.dns'], self.server.profiles[ETH0]['ipv4.ignore-auto-dns']), ('192.0.2.53', 'no'))
        self.server.refuse.add(('device', 'reapply'))
        self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.60']}, 'The server did not accept the change.')
        self.assertFalse((folder / 'guard').exists())
        self.assertEqual(self.server.profiles[ETH0]['ipv4.dns'], '192.0.2.53')

    def test_networkmanager_holds_the_dns_servers_of_its_profile(self):
        self.server.networkmanager()
        dns = self.server.state()[0]['dns']
        self.assertEqual((dns['source'], dns['editable'], dns['automatic'], dns['card']), ('NetworkManager', True, True, 'eth0'))
        state = self.server.apply({'kind': 'dns', 'servers': ['192.0.2.60', '2001:db8::53', '192.0.2.61']})
        self.assertEqual(state['guard'], 60)
        self.assertEqual(self.server.commands('nmcli'), [
            'connection modify %s ipv4.dns 192.0.2.60 192.0.2.61 ipv4.ignore-auto-dns yes ipv6.dns 2001:db8::53 ipv6.ignore-auto-dns yes' % ETH0,
            'device reapply eth0'])
        self.assertEqual((self.server.profiles[ETH0]['ipv4.dns'], self.server.profiles[ETH0]['ipv6.dns']), ('192.0.2.60,192.0.2.61', '2001:db8::53'))
        self.server.calls.clear()
        self.server.fire()
        old = 'connection modify %s ipv4.dns 192.0.2.53 ipv4.ignore-auto-dns no ipv6.dns  ipv6.ignore-auto-dns no' % ETH0
        self.assertEqual(self.server.commands('nmcli'), [old, 'device reapply eth0', old, 'device reapply eth0'])
        self.assertEqual((self.server.profiles[ETH0]['ipv4.dns'], self.server.profiles[ETH0]['ipv4.ignore-auto-dns']), ('192.0.2.53', 'no'))
        self.server.network(OTHER).confirm()
        self.server.calls.clear()
        self.server.apply({'kind': 'dns', 'servers': []})
        self.assertEqual(self.server.commands('nmcli')[0], 'connection modify %s ipv4.dns  ipv4.ignore-auto-dns no ipv6.dns  ipv6.ignore-auto-dns no' % ETH0)
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['confirmed'], kept['saved']), (True, True))
        self.assertEqual(len(self.server.commands('nmcli')), 2)

    def test_networkmanager_dns_only_where_a_saved_profile_carries_the_default_route(self):
        self.server.networkmanager()
        self.server.profiles[ETH0]['ipv6.method'] = 'disabled'
        self.server.refused(self, {'kind': 'dns', 'servers': ['2001:db8::53']}, BAD_DNS)
        self.server.apply({'kind': 'dns', 'servers': ['192.0.2.60']})
        self.assertEqual(self.server.commands('nmcli')[0], 'connection modify %s ipv4.dns 192.0.2.60 ipv4.ignore-auto-dns yes' % ETH0)
        self.server.network(OTHER).confirm()
        self.server.profiles[ETH0]['file'] = '/run/NetworkManager/system-connections/eth0.nmconnection'
        dns = self.server.state()[0]['dns']
        self.assertEqual((dns['source'], dns['editable'], dns['card']), ('NetworkManager', False, ''))
        self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.60']}, BLOCKED)

    def test_a_server_without_json_output_is_read_from_sys_and_text(self):
        wanted = ('name', 'enabled', 'carrier', 'mac', 'mtu', 'master', 'lower', 'addresses', 'gateways', 'routes', 'protected', 'actions', 'rx', 'tx')
        with_json = self.server.state()[1]
        self.server.json = False
        self.server.calls.clear()
        state, plain = self.server.state()
        self.assertEqual(list(plain), list(with_json))
        for name, card in plain.items():
            self.assertEqual({key: card[key] for key in wanted}, {key: with_json[name][key] for key in wanted}, name)
        self.assertEqual([plain[name]['kind'] for name in ('lo', 'eth0', 'br0', 'wg0', 'veth1', 'eth0.10')], ['loopback', '', 'bridge', 'wireguard', 'tun', 'vlan'])
        self.assertEqual((plain['eth1']['min_mtu'], plain['eth1']['max_mtu']), (68, 65535))
        self.assertEqual((state['session'], state['editable']), ({'card': 'eth0', 'address': '192.0.2.10', 'client': '198.51.100.7'}, True))
        self.assertEqual([' '.join(call[1:]) for call in self.server.calls if call[0] == 'ip'],
                         ['-j -d addr show', '-o addr show', '-4 route show', '-6 route show', 'route get 198.51.100.7'])
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        self.assertEqual([words for words in self.server.commands() if ' add ' in words or ' del ' in words], ['-4 addr add 10.20.0.9/24 brd + dev eth1'])
        self.assertEqual(self.server.texts('eth1'), ['10.20.0.5/24', '10.20.0.9/24'])
        self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.10/24'}, WAITING)
        self.server.network(OTHER).confirm()
        self.server.refused(self, {'kind': 'address_add', 'card': 'eth1', 'address': '198.51.100.1/24'}, WOULD_CUT)
        self.server.refuse.add('ip')
        with self.assertRaises(REMOTE.Error) as caught:
            self.server.state()
        self.assertEqual((caught.exception.code, caught.exception.detail), ('unsupported', 'ip'))

    def test_reads_the_text_of_ip_as_real_systems_print_it(self):
        routes = REMOTE.plain_routes(
            'default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100 \n'
            '10.50.0.0/16 via 10.20.0.1 dev eth1 \n'
            '192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10 metric 100 \n'
            'unreachable 10.9.0.0/16 dev lo metric 1024 \n'
            'default proto static metric 20 \n\tnexthop via 192.0.2.1 dev eth0 weight 1 \n\tnexthop via 192.0.2.2 dev eth0 weight 1 \n'
            'default via fe80::ff dev eth0 proto ra metric 1024 expires 1500sec pref medium\n'
            '10.8.0.0/24 via inet6 fe80::1 dev eth2\n\n')
        self.assertEqual(routes[0], {'dst': 'default', 'gateway': '192.0.2.1', 'dev': 'eth0', 'protocol': 'dhcp', 'metric': 100, 'prefsrc': '192.0.2.10'})
        self.assertEqual(routes[1], {'dst': '10.50.0.0/16', 'gateway': '10.20.0.1', 'dev': 'eth1'})
        self.assertEqual((routes[2]['protocol'], routes[2]['scope'], 'gateway' in routes[2]), ('kernel', 'link', False))
        self.assertEqual((routes[3]['type'], routes[3]['dst']), ('unreachable', '10.9.0.0/16'))
        self.assertEqual((routes[4]['nexthops'], 'dev' in routes[4]), (True, False))
        self.assertEqual((routes[5]['gateway'], routes[5]['protocol'], routes[5]['metric']), ('fe80::ff', 'ra', 1024))
        self.assertEqual((routes[6]['gateway'], len(routes)), ('fe80::1', 7))
        self.assertEqual(REMOTE.plain_routes('198.51.100.7 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0 '), [
            {'dst': '198.51.100.7', 'gateway': '192.0.2.1', 'dev': 'eth0', 'prefsrc': '192.0.2.10'}])
        self.server.json = False
        text = ('1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n'
                '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global dynamic noprefixroute eth0\\       valid_lft 86292sec preferred_lft 86292sec\n'
                '2: eth0    inet 192.0.2.11/24 scope global secondary eth0\\       valid_lft forever preferred_lft forever\n'
                '2: eth0    inet6 fe80::5054:ff:fe00:2/64 scope link \\       valid_lft forever preferred_lft forever\n'
                '7: wg0    inet 10.99.0.1 peer 10.99.0.2/32 scope global wg0\\       valid_lft forever preferred_lft forever\n'
                '9: eth0.10@eth0    inet 10.10.0.2/24 scope global eth0.10\\       valid_lft forever preferred_lft forever\n'
                '3: eth1    inet 10.20.0.5 scope global eth1\n3: eth1    inet broken/24 scope global eth1\n44: gone0    inet 10.0.0.1/8 scope global gone0\n')
        network = self.server.network()
        network.lines = lambda arguments: text
        cards = network.cards()
        self.assertEqual([(entry['address'], entry['dynamic'], entry['secondary']) for entry in cards['eth0']['addresses']],
                         [('192.0.2.10/24', True, False), ('192.0.2.11/24', False, True), ('fe80::5054:ff:fe00:2/64', False, False)])
        self.assertEqual([(entry['address'], entry['peer']) for entry in cards['wg0']['addresses']], [('10.99.0.1/32', True)])
        self.assertEqual([entry['address'] for entry in cards['eth0.10']['addresses']], ['10.10.0.2/24'])
        self.assertEqual([entry['address'] for entry in cards['eth1']['addresses']], ['10.20.0.5/32'])
        self.assertNotIn('gone0', cards)

    def test_nothing_is_changed_when_the_timer_does_not_start(self):
        self.server.starts = False
        seconds, REMOTE.START_SECONDS = REMOTE.START_SECONDS, 0.3
        try:
            with self.assertRaises(REMOTE.Error) as caught:
                self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        finally:
            REMOTE.START_SECONDS = seconds
        self.assertEqual((str(caught.exception), caught.exception.code), ('The server operation could not be completed safely.', 'uncertain'))
        self.assertEqual((self.server.commands(), len(self.server.spawned)), ([], 1))
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        self.assertFalse((folder / 'guard').exists() or (folder / 'pending').exists())
        self.assertTrue(self.server.state()[0]['editable'])
        self.server.starts = True
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        self.assertFalse((folder / 'guard-started').exists())

    def test_netplan_keeps_what_it_shows_it_took(self):
        self.server.netplan()
        self.server.links['br0']['addresses'].append(address('2001:db8:5::1/64'))
        self.server.connected()
        cards = self.server.state()[1]
        self.assertEqual([(cards[name]['manager'], cards[name]['persist']) for name in ('eth0', 'eth1', 'eth2', 'br0')],
                         [('', []), ('netplan', ['address', 'mtu']), ('netplan', []), ('netplan', ['address', 'mtu'])])
        self.assertIn(['netplan', 'get', 'ethernets.eth1'], self.server.calls)
        self.assertIn(['netplan', 'get', 'bridges.br0'], self.server.calls)
        target = self.server.root / REMOTE.NETPLAN_FILE
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        self.assertFalse(target.exists())
        self.server.calls.clear()
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['confirmed'], kept['saved']), (True, True))
        self.assertEqual(json.loads(target.read_text()), {'network': {'version': 2, 'ethernets': {'eth1': {'addresses': ['10.20.0.9/24']}}}})
        self.assertEqual(oct(target.stat().st_mode & 0o777), '0o600')
        tools = [' '.join(call[1:]) for call in self.server.calls if call[0] == 'netplan']
        first = tools.index('get ethernets.eth1.addresses')
        self.assertEqual(tools[first:first + 3], ['get ethernets.eth1.addresses', 'get ethernets.eth1.addresses', 'generate'])
        self.assertNotIn('apply', ' '.join(tools))
        self.server.apply({'kind': 'address_add', 'card': 'br0', 'address': '2001:db8:5::2/64'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.server.apply({'kind': 'mtu', 'card': 'eth1', 'mtu': 1400})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(json.loads(target.read_text())['network'], {'version': 2, 'bridges': {'br0': {'addresses': ['2001:db8:5::2/64']}},
                                                                    'ethernets': {'eth1': {'addresses': ['10.20.0.9/24'], 'mtu': 1400}}})
        self.server.apply({'kind': 'address_remove', 'card': 'br0', 'address': '2001:db8:5::2/64'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertNotIn('bridges', json.loads(target.read_text())['network'])
        self.server.apply({'kind': 'address_remove', 'card': 'br0', 'address': '2001:db8:5::1/64'})
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertNotIn('bridges', json.loads(target.read_text())['network'])
        self.server.apply({'kind': 'gateway', 'card': 'br0', 'family': 4, 'gateway': '172.16.0.254'})
        self.assertIsNone(self.server.network(OTHER).confirm()['saved'])

    def test_netplan_file_is_put_back_when_its_check_times_out(self):
        self.server.netplan()
        target = self.server.root / REMOTE.NETPLAN_FILE
        real, failed = REMOTE.Network.text, []

        def text(network, arguments, timeout=20):
            if arguments[-1] == 'generate' and not failed:
                failed.append(True)
                raise REMOTE.Error('A server command timed out.', 'timeout')
            return real(network, arguments, timeout)
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        with mock.patch.object(REMOTE.Network, 'text', text):
            self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertTrue(failed)
        self.assertFalse(target.exists())

    def test_netplan_is_left_as_it_was_when_its_answer_is_not_the_expected_one(self):
        self.server.netplan()
        target = self.server.root / REMOTE.NETPLAN_FILE
        self.server.generates = False
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.9/24'})
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertFalse(target.exists())
        self.server.generates = True
        self.server.joins = False
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.10/24'})
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertFalse(target.exists())
        self.server.joins = True
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.11/24'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        before = target.read_text()
        self.server.generates = False
        self.server.apply({'kind': 'mtu', 'card': 'eth1', 'mtu': 1400})
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(target.read_text(), before)
        self.server.generates = True
        self.server.apply({'kind': 'address_add', 'card': 'eth1', 'address': '10.20.0.12/24'})
        (self.server.root / 'run/systemd/netif/links/3').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/eth1.network\n')
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(target.read_text(), before)
        (self.server.root / 'run/systemd/netif/links/3').write_text('ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n')
        target.write_text('network:\n  version: 2\n')
        self.assertEqual(self.server.state()[1]['eth1']['persist'], [])
        target.write_text(before)
        self.assertEqual(self.server.state()[1]['eth1']['persist'], ['address', 'mtu'])
        (self.server.root / 'etc/netplan').chmod(0o777)
        self.assertEqual(self.server.state()[1]['eth1']['persist'], [])
        (self.server.root / 'etc/netplan').chmod(0o755)
        (self.server.root / 'bin/netplan').unlink()
        self.assertEqual(self.server.state()[1]['eth1']['persist'], [])

    def test_names_what_configures_a_card(self):
        (self.server.root / 'etc/sysconfig/network').mkdir(parents=True)
        (self.server.root / 'etc/sysconfig/network/ifcfg-eth1').write_text("BOOTPROTO='dhcp'\n")
        cards = self.server.state()[1]
        self.assertEqual([(cards[name]['manager'], cards[name]['persist']) for name in ('eth0', 'eth1')], [('', []), ('wicked', [])])
        (self.server.root / 'etc/sysconfig/network/ifcfg-eth1').unlink()
        (self.server.root / 'run/dhcpcd').mkdir()
        (self.server.root / 'run/dhcpcd/pid').write_text('412\n')
        cards = self.server.state()[1]
        self.assertEqual([cards[name]['manager'] for name in ('eth0', 'eth1', 'br0')], ['', 'dhcpcd', ''])

    def test_the_timer_script_undoes_or_stands_down(self):
        shell = next((path for path in ('/bin/sh', '/usr/bin/sh') if os.path.exists(path)), None)
        touch = next((path for path in ('/usr/bin/touch', '/bin/touch') if os.path.exists(path)), None)
        if not shell or not touch:
            self.skipTest('no shell')
        (self.server.root / 'bin/sh').unlink()
        (self.server.root / 'bin/sh').symlink_to(shell)
        folder = self.server.root / REMOTE.STATE_DIRECTORY
        started = []

        def spawn(launch, environment):
            started.append(subprocess.Popen(launch, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment))
        seconds, REMOTE.GUARD_SECONDS = REMOTE.GUARD_SECONDS, 1
        try:
            for confirmed in (False, True):
                proof = self.server.root / ('undone it' if not confirmed else 'kept')
                network = REMOTE.Network(LOGIN, root=str(self.server.root), programs=(str(self.server.root / 'bin'),), run=self.server.run,
                                         trusted=lambda path: path, owner=os.getuid(), spawn=spawn)
                network.guard([[touch, str(proof)], ['/nonexistent/program', 'x']], {'action': {}})
                self.assertTrue(network.guard_pending())
                if confirmed:
                    REMOTE.Network(OTHER, root=str(self.server.root), programs=(str(self.server.root / 'bin'),), run=self.server.run,
                                   trusted=lambda path: path, owner=os.getuid(), spawn=spawn).confirm()
                self.assertEqual(started[-1].wait(20), 0)
                self.assertEqual((proof.exists(), (folder / 'guard-undone').exists(), (folder / 'guard').exists()), (not confirmed, not confirmed, False))
                (folder / 'guard-undone').unlink(missing_ok=True)
        finally:
            REMOTE.GUARD_SECONDS = seconds

    def tool(self, *names):
        for name in names:
            (self.server.root / 'bin' / name).write_text('')

    def test_names_the_server_and_renames_it(self):
        state = self.server.state()[0]
        self.assertEqual(state['hostname'], {'name': 'web01.example.test', 'editable': False, 'lasting': True})
        self.server.refused(self, {'kind': 'hostname', 'name': 'web02'}, BLOCKED)
        self.tool('hostnamectl')
        before = self.server.state()[0]
        self.assertTrue(before['hostname']['editable'])
        for name in ('', '-web', 'web-', 'web_1', 'web 1', 'a' * 65, 'web..x', 'web01.example.test', 7):
            self.server.refused(self, {'kind': 'hostname', 'name': name}, BAD_HOST)
        after = self.server.apply({'kind': 'hostname', 'name': 'web02.example.test'})
        self.assertEqual((after['hostname']['name'], after['saved'], after['guard']), ('web02.example.test', True, 0))
        self.assertEqual(self.server.commands('hostnamectl'), ['set-hostname web02.example.test'])
        self.assertNotEqual(after['snapshot'], before['snapshot'])
        self.assertEqual((self.server.root / 'etc/hosts').read_text(), '127.0.0.1 localhost\n127.0.1.1 web02.example.test web02\n192.0.2.77 web01-db\n')
        self.assertFalse((self.server.root / REMOTE.STATE_DIRECTORY / 'guard').exists())

    def test_without_hostnamectl_the_name_lasts_only_in_a_plain_file(self):
        self.tool('hostname')
        after = self.server.apply({'kind': 'hostname', 'name': 'web03'})
        self.assertEqual((after['hostname']['name'], after['saved']), ('web03', True))
        self.assertEqual((self.server.root / 'etc/hostname').read_text(), 'web03\n')
        (self.server.root / 'etc/hostname').unlink()
        (self.server.root / 'elsewhere').write_text('kept\n')
        (self.server.root / 'etc/hostname').symlink_to(self.server.root / 'elsewhere')
        self.assertFalse(self.server.state()[0]['hostname']['lasting'])
        after = self.server.apply({'kind': 'hostname', 'name': 'web04'})
        self.assertEqual((after['hostname']['name'], after['saved'], (self.server.root / 'elsewhere').read_text()), ('web04', False, 'kept\n'))
        self.server.renames = False
        with self.assertRaises(REMOTE.Error) as caught:
            self.server.apply({'kind': 'hostname', 'name': 'web05'})
        self.assertEqual(caught.exception.code, 'refused')

    def test_tries_a_name_and_a_ping_from_the_server(self):
        self.assertFalse(self.server.state()[0]['ping'])
        network = self.server.network()
        network.resolve = lambda host, port, type: [(2, 1, 6, '', ('192.0.2.80', 0)), (2, 1, 6, '', ('192.0.2.80', 0)), (10, 1, 6, '', ('2001:db8::80', 0, 0, 0))]
        self.assertEqual(network.test({'host': 'www.example.test'}),
                         {'ok': True, 'host': 'www.example.test', 'addresses': ['192.0.2.80', '2001:db8::80'], 'pinged': '', 'sent': 0, 'received': 0, 'average': ''})
        self.tool('ping')
        self.assertTrue(self.server.state()[0]['ping'])
        network = self.server.network()
        network.resolve = lambda host, port, type: [(2, 1, 6, '', ('192.0.2.80', 0))]
        found = network.test({'host': 'www.example.test'})
        self.assertEqual((found['pinged'], found['sent'], found['received'], found['average']), ('192.0.2.80', 3, 2, '0.405'))
        self.assertEqual(self.server.commands('ping'), ['-4 -n -c 3 -W 2 192.0.2.80'])
        (self.server.root / 'bin/ping').unlink()
        self.tool('busybox')
        (self.server.root / 'bin/ping').symlink_to(self.server.root / 'bin/busybox')
        self.server.pings = '3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 0.1/0.2/0.3 ms\n'
        self.server.calls.clear()
        network = self.server.network()
        network.resolve = None
        found = network.test({'host': '2001:db8::80'})
        self.assertEqual((found['addresses'], found['sent'], found['received'], found['average']), (['2001:db8::80'], 3, 3, '0.2'))
        self.assertEqual(self.server.commands('ping'), ['-6 -c 3 -W 2 2001:db8::80'])

        def unknown(host, port, type):
            raise OSError('unknown name')
        network.resolve = unknown
        self.server.calls.clear()
        self.assertEqual((network.test({'host': 'nowhere.example.test'})['addresses'], self.server.commands('ping')), ([], []))
        for host in ('', 'a b', '-c', 'x' * 254, 'fe80::1%eth0', '$(id)', 'a;b', None, 5):
            with self.assertRaises(REMOTE.Error) as caught:
                network.test({'host': host})
            self.assertEqual(str(caught.exception), BAD_TARGET)

    def test_shows_speed_duplex_and_traffic_at_this_moment(self):
        self.server.duplex = {'eth0': 'full', 'eth2': 'half'}
        self.server.publish()
        cards = self.server.state()[1]
        self.assertEqual((cards['eth0']['speed'], cards['eth0']['duplex'], cards['eth1']['duplex'], 'rx_rate' in cards['eth0']), (1000, 'full', '', False))
        nap = REMOTE.time.sleep

        def busy(seconds):
            (self.server.root / 'sys/class/net/eth0/statistics/rx_bytes').write_text('5000\n')
            nap(seconds)
        with mock.patch.object(REMOTE.time, 'sleep', busy):
            measured = {card['name']: card for card in self.server.network().state(rates=True)['cards']}
        self.assertTrue(3000 / 0.6 < measured['eth0']['rx_rate'] <= 3000 / 0.3, measured['eth0']['rx_rate'])
        self.assertEqual((measured['eth0']['tx_rate'], measured['eth1']['rx_rate']), (0, 0))
        self.assertEqual(self.server.network().state(rates=True)['snapshot'], self.server.state()[0]['snapshot'])

    def test_adds_and_removes_a_route(self):
        self.server.routes[4] += [{'dst': '198.51.100.0/24', 'gateway': '192.0.2.1', 'dev': 'eth0', 'protocol': 'static'},
                                  {'dst': '10.80.0.0/16', 'gateway': '10.20.0.1', 'dev': 'eth1', 'protocol': 'dhcp'}]
        cards = self.server.state()[1]
        self.assertEqual(cards['eth1']['static'], [
            {'family': 4, 'destination': '10.50.0.0/16', 'gateway': '10.20.0.1', 'metric': 0, 'session': False, 'removable': True},
            {'family': 4, 'destination': '10.80.0.0/16', 'gateway': '10.20.0.1', 'metric': 0, 'session': False, 'removable': False}])
        self.assertEqual(cards['eth0']['static'], [{'family': 4, 'destination': '198.51.100.0/24', 'gateway': '192.0.2.1', 'metric': 0, 'session': True,
                                                    'removable': False}])
        self.server.refused(self, {'kind': 'route_remove', 'card': 'eth0', 'family': 4, 'destination': '198.51.100.0/24', 'gateway': '192.0.2.1'}, BLOCKED)
        self.server.refused(self, {'kind': 'route_remove', 'card': 'eth1', 'family': 4, 'destination': '10.80.0.0/16', 'gateway': '10.20.0.1'}, BLOCKED)
        self.server.refused(self, {'kind': 'route_remove', 'card': 'eth1', 'family': 4, 'destination': '10.99.0.0/16', 'gateway': ''}, INVALID)
        for destination, gateway, message in (('0.0.0.0/0', '10.20.0.1', BAD_DESTINATION), ('default', '10.20.0.1', BAD_DESTINATION),
                                              ('224.0.0.0/4', '', BAD_DESTINATION), ('127.0.0.0/8', '', BAD_DESTINATION),
                                              ('2001:db8:9::/64', '', BAD_DESTINATION), ('10.60.0.0/16%eth1', '', BAD_DESTINATION),
                                              ('10.60.0.0/16', '192.0.2.1', BAD_GATEWAY), ('10.60.0.0/16', '10.20.0.5', BAD_GATEWAY),
                                              ('10.60.0.0/16', 'router', BAD_GATEWAY), ('10.50.0.0/16', '10.20.0.1', ROUTE_EXISTS),
                                              ('198.51.100.0/25', '10.20.0.1', WOULD_CUT)):
            self.server.refused(self, {'kind': 'route_add', 'card': 'eth1', 'destination': destination, 'gateway': gateway}, message)
        self.server.refused(self, {'kind': 'route_add', 'card': 'eth2', 'destination': '10.60.0.0/16', 'gateway': ''}, BLOCKED)
        self.assertEqual(self.server.commands(), [])
        after = self.server.apply({'kind': 'route_add', 'card': 'eth1', 'destination': '10.60.0.7/16', 'gateway': '10.20.0.1'})
        self.assertEqual(self.server.commands(), ['-4 route add 10.60.0.0/16 via 10.20.0.1 dev eth1 proto static'])
        self.assertEqual(after['guard'], REMOTE.GUARD_SECONDS)
        self.server.fire()
        self.assertNotIn('10.60.0.0/16 via 10.20.0.1', self.server.state()[1]['eth1']['routes'])
        self.server.network(OTHER).state(consume=True)
        self.server.apply({'kind': 'route_add', 'card': 'eth1', 'destination': '10.61.0.0/16', 'gateway': ''})
        kept = self.server.network(OTHER).confirm()
        self.assertEqual((kept['confirmed'], kept['saved']), (True, None))
        self.assertIn('10.61.0.0/16', self.server.state()[1]['eth1']['routes'])
        self.server.calls.clear()
        self.server.apply({'kind': 'route_remove', 'card': 'eth1', 'family': 4, 'destination': '10.50.0.0/16', 'gateway': '10.20.0.1'})
        self.assertEqual(self.server.commands(), ['-4 route del 10.50.0.0/16 via 10.20.0.1 dev eth1'])
        self.server.fire()
        self.assertIn('10.50.0.0/16 via 10.20.0.1', self.server.state()[1]['eth1']['routes'])

    def test_networkmanager_keeps_a_route_and_shows_that_it_took_it(self):
        self.server.networkmanager()
        self.server.apply({'kind': 'route_add', 'card': 'eth0', 'destination': '10.70.0.0/24', 'gateway': '192.0.2.1'})
        self.assertEqual(self.server.commands('nmcli'), [])
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s +ipv4.routes 10.70.0.0/24 192.0.2.1' % ETH0])
        self.assertEqual(self.server.profiles[ETH0]['ipv4.routes'], '10.70.0.0/24 192.0.2.1')
        self.server.calls.clear()
        self.server.apply({'kind': 'route_remove', 'card': 'eth0', 'family': 4, 'destination': '10.70.0.0/24', 'gateway': '192.0.2.1'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s -ipv4.routes 10.70.0.0/24 192.0.2.1' % ETH0])
        self.assertEqual(self.server.profiles[ETH0]['ipv4.routes'], '')
        self.server.profiles[ETH0]['ipv4.routes'] = '{ ip = 10.71.0.0/24, nh = 192.0.2.1, mt = 50 }; { ip = 10.72.0.0/24 }'
        self.server.routes[4].append({'dst': '10.71.0.0/24', 'gateway': '192.0.2.1', 'dev': 'eth0', 'protocol': 'static', 'metric': 50})
        self.server.calls.clear()
        self.server.apply({'kind': 'route_remove', 'card': 'eth0', 'family': 4, 'destination': '10.71.0.0/24', 'gateway': '192.0.2.1'})
        self.assertFalse(self.server.network(OTHER).confirm()['saved'])
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s -ipv4.routes 10.71.0.0/24 192.0.2.1 50' % ETH0])
        self.server.profiles[ETH0]['ipv4.routes'] = '10.73.0.0/24 192.0.2.1 50, 10.73.0.0/24 192.0.2.2 200'
        self.server.routes[4].append({'dst': '10.73.0.0/24', 'gateway': '192.0.2.1', 'dev': 'eth0', 'protocol': 'static', 'metric': 50})
        self.server.calls.clear()
        self.server.apply({'kind': 'route_remove', 'card': 'eth0', 'family': 4, 'destination': '10.73.0.0/24', 'gateway': '192.0.2.1'})
        self.server.network(OTHER).confirm()
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s -ipv4.routes 10.73.0.0/24 192.0.2.1 50' % ETH0])
        self.assertIn('10.73.0.0/24 192.0.2.2 200', self.server.profiles[ETH0]['ipv4.routes'])

    def test_changes_the_search_domains_with_the_dns_servers(self):
        target = self.server.root / 'etc/resolv.conf'
        self.server.links['eth1']['addresses'] = [address('10.20.0.5/24')]
        for search in (['bad domain'], ['a.test', 'a.test'], ['x.test'] * 7, 'a.test', [5], ['-a.test']):
            self.server.refused(self, {'kind': 'dns', 'servers': ['192.0.2.53'], 'search': search}, BAD_SEARCH)
        self.server.apply({'kind': 'dns', 'servers': ['192.0.2.60'], 'search': ['office.test', 'lab.office.test']})
        self.assertEqual(target.read_text(), '# office\nsearch office.test lab.office.test\nnameserver 192.0.2.60\noptions timeout:2\n')
        self.assertEqual(self.server.network(OTHER).confirm()['dns']['search'], ['office.test', 'lab.office.test'])
        self.server.apply({'kind': 'dns', 'servers': ['192.0.2.61']})
        self.assertIn('search office.test lab.office.test\n', target.read_text())
        self.server.network(OTHER).confirm()
        self.server.apply({'kind': 'dns', 'servers': ['192.0.2.62'], 'search': []})
        self.assertEqual(target.read_text(), '# office\nnameserver 192.0.2.62\noptions timeout:2\n')
        self.server.fire()
        self.assertIn('search office.test lab.office.test\n', target.read_text())

    def test_networkmanager_holds_the_search_domains_of_its_profile(self):
        self.server.networkmanager()
        self.server.profiles[ETH0]['ipv4.dns-search'] = 'old.test'
        self.server.apply({'kind': 'dns', 'servers': ['192.0.2.60'], 'search': ['office.test', 'lab.test']})
        self.assertEqual(self.server.commands('nmcli')[0], 'connection modify %s ipv4.dns 192.0.2.60 ipv4.ignore-auto-dns yes ipv4.dns-search office.test,lab.test '
                         'ipv6.dns  ipv6.ignore-auto-dns yes ipv6.dns-search office.test,lab.test' % ETH0)
        self.server.fire()
        self.assertEqual((self.server.profiles[ETH0]['ipv4.dns-search'], self.server.profiles[ETH0]['ipv4.dns']), ('old.test', '192.0.2.53'))

    def test_switches_between_dhcp_and_a_fixed_address_only_with_networkmanager(self):
        self.assertFalse(any('method' in card['actions'] or card['method'] for card in self.server.state()[1].values()))
        self.server.networkmanager()
        cards = self.server.state()[1]
        self.assertEqual([(cards[name]['method'], 'method' in cards[name]['actions']) for name in ('eth0', 'eth1', 'eth2')],
                         [('manual', True), ('', False), ('', False)])
        self.server.refused(self, {'kind': 'method', 'card': 'eth0', 'mode': 'manual'}, BLOCKED)
        self.server.refused(self, {'kind': 'method', 'card': 'eth0', 'mode': 'dhcp'}, BLOCKED)
        self.server.refused(self, {'kind': 'method', 'card': 'eth1', 'mode': 'manual'}, BLOCKED)
        after = self.server.apply({'kind': 'method', 'card': 'eth0', 'mode': 'auto'})
        self.assertEqual(self.server.commands('nmcli'), ['connection modify %s ipv4.method auto ipv4.addresses 192.0.2.10/24 ipv4.gateway 192.0.2.1' % ETH0,
                                                        'device reapply eth0'])
        self.assertEqual((after['guard'], {card['name']: card for card in after['cards']}['eth0']['method']), (REMOTE.GUARD_SECONDS, 'auto'))
        self.server.fire()
        profile = self.server.profiles[ETH0]
        self.assertEqual((profile['ipv4.method'], profile['ipv4.addresses'], profile['ipv4.gateway']), ('manual', '192.0.2.10/24,192.0.2.11/24', '192.0.2.1'))
        self.server.network(OTHER).state(consume=True)
        self.server.apply({'kind': 'method', 'card': 'eth0', 'mode': 'auto'})
        self.assertTrue(self.server.network(OTHER).confirm()['saved'])
        self.server.calls.clear()
        self.server.apply({'kind': 'method', 'card': 'eth0', 'mode': 'manual'})
        self.assertEqual(self.server.commands('nmcli')[0], 'connection modify %s ipv4.method manual ipv4.addresses 192.0.2.10/24,192.0.2.11/24 '
                         'ipv4.gateway 192.0.2.1 ipv4.dns 192.0.2.53' % ETH0)
        self.server.network(OTHER).confirm()

    def test_a_card_that_does_not_carry_the_connection_switches_completely(self):
        self.server.networkmanager()
        self.server.profiles[ETH1]['file'] = '/etc/NetworkManager/system-connections/eth1.nmconnection'
        self.assertEqual(self.server.state()[1]['eth1']['method'], 'auto')
        self.server.apply({'kind': 'method', 'card': 'eth1', 'mode': 'manual'})
        self.assertEqual(self.server.commands('nmcli')[0], 'connection modify %s ipv4.method manual ipv4.addresses 10.20.0.5/24 ipv4.gateway  '
                         'ipv4.dns 192.0.2.53 192.0.2.54' % ETH1)
        self.server.network(OTHER).confirm()
        self.server.calls.clear()
        self.server.apply({'kind': 'method', 'card': 'eth1', 'mode': 'auto'})
        self.assertEqual(self.server.commands('nmcli')[0], 'connection modify %s ipv4.method auto ipv4.addresses  ipv4.gateway ' % ETH1)
        self.server.network(OTHER).confirm()
        self.server.profiles[ETH1]['ipv4.dns'] = ''
        (self.server.root / 'etc/resolv.conf').write_text('nameserver 127.0.0.53\n')
        self.server.refused(self, {'kind': 'method', 'card': 'eth1', 'mode': 'manual'}, NO_DNS)
        (self.server.root / 'etc/resolv.conf').write_text('nameserver 192.0.2.53\n')
        network = self.server.network()
        snapshot = network.state()['snapshot']
        real = network.profile
        network.profile = lambda uuid, names: dict(real(uuid, names), **{'ipv4.method': 'manual'})
        with self.assertRaises(REMOTE.Error) as caught:
            network.apply({'snapshot': snapshot, 'action': {'kind': 'method', 'card': 'eth1', 'mode': 'manual'}})
        self.assertEqual(str(caught.exception), CHANGED)

    def test_stays_small_enough_to_travel_and_reads_the_connection_before_root(self):
        source = (ROOT / 'src/server_network_remote.py').read_text()
        self.assertLessEqual(len(source.encode()) + 8192, 96 * 1024)
        old = os.environ.get('SSH_CONNECTION')
        try:
            os.environ['SSH_CONNECTION'] = '198.51.100.7 50122 192.0.2.10 22'
            first = REMOTE.context()
            os.environ['SSH_CONNECTION'] = '198.51.100.7 50123 192.0.2.10 22'
            second = REMOTE.context()
            os.environ['SSH_CONNECTION'] = 'broken'
            none = REMOTE.context()
        finally:
            if old is None:
                os.environ.pop('SSH_CONNECTION', None)
            else:
                os.environ['SSH_CONNECTION'] = old
        self.assertEqual((first['client'], first['server'], len(first['session'])), ('198.51.100.7', '192.0.2.10', 16))
        self.assertNotEqual(first['session'], second['session'])
        self.assertEqual((none['client'], none['server'], none['session']), ('', '', ''))
        self.assertEqual(str(REMOTE.address_of('::ffff:192.0.2.10')), '192.0.2.10')
        self.assertEqual(str(REMOTE.address_of('fe80::1%eth0')), 'fe80::1')
        self.assertIsNone(REMOTE.address_of('server.example'))
        self.assertEqual(REMOTE.nm_fields('ipv6.dns:2001\\:db8\\:\\:1,2001\\:db8\\:\\:2'), ['ipv6.dns', '2001:db8::1,2001:db8::2'])

if __name__ == '__main__':
    unittest.main()
