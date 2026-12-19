import contextlib
import tempfile
import socket
from bisect import bisect_left, bisect_right

TOPICS = ('site',)
INVALID = 'The server management request is invalid.'
FAILED = 'The server operation could not be completed safely.'
S2S_ZONE, S2S_POLICY = 'nito-s2s', 'nito-s2s-in'
PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))

def check(value, detail=''):
    if not value:
        fail(FAILED if detail else INVALID, 'invalid', detail)

def identifier(value):
    check(isinstance(value, str) and re.fullmatch('[a-f0-9]{32}', value))
    return value

def valid_key(value):
    check(isinstance(value, str) and re.fullmatch('[A-Za-z0-9+/]{43}=', value))
    raw = base64.b64decode(value)
    check(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == value)
    return value

def network(value):
    check(isinstance(value, str))
    try:
        net = ipaddress.IPv4Network(value)
    except ValueError:
        fail(INVALID, 'invalid')
    check(str(net) == value and net.prefixlen <= 30 and
          any(net.network_address in n and net.broadcast_address in n for n in PRIVATE))
    return net

USERS4 = ipaddress.ip_network('10.77.0.0/24')
USERS6 = ipaddress.ip_network('fd77:6e69:746f::/64')
GLOBAL6 = ipaddress.ip_network('2000::/3')
LOCAL6 = ipaddress.ip_network('fd00::/8')

def lan6(value):
    check(isinstance(value, str) and '%' not in value)
    try:
        net = ipaddress.IPv6Network(value)
    except ValueError:
        fail(INVALID, 'invalid')
    check(str(net) == value and 48 <= net.prefixlen <= 126 and
          (net.network_address in LOCAL6 or net.network_address in GLOBAL6))
    return net

def member(value, net):
    check(isinstance(value, str) and '%' not in value)
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        fail(INVALID, 'invalid')
    check(str(ip) == value and ip in net and ip != net.network_address and
          (ip.version == 6 or ip != net.broadcast_address))

def endpoint_ip(ip):
    if ip.version == 6:
        return (ip in LOCAL6 or ip in GLOBAL6) and ip not in USERS6
    return not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or
                str(ip) == '255.255.255.255' or ip in USERS4)

def public_host(value):
    check(isinstance(value, str) and 0 < len(value) <= 253 and '%' not in value)
    try:
        ip = ipaddress.ip_address(value)
        check(str(ip) == value and endpoint_ip(ip))
    except ValueError:
        check(re.search('[a-zA-Z]', value) and all(
            re.fullmatch('[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', item)
            for item in value.split('.')))

def families(site):
    return site.get('family', '4')

def tunnel6(gid, site):
    return str(ipaddress.IPv6Address((0xfd5a << 112) | (int(gid[:12], 16) << 64)
                                    | int(ipaddress.IPv4Address(site['address']))))

def published(site, version):
    if site['access'] == 'all':
        return [site['lan' if version == '4' else 'lan6']]
    return [ip + ('/32' if version == '4' else '/128') for ip in site['devices']
            if (':' in ip) == (version == '6')]

def ranges(site, gid, local):
    result = []
    for version in families(site):
        if version in families(local):
            result.append(site['address'] + '/32' if version == '4' else tunnel6(gid, site) + '/128')
            result.extend(published(site, version))
    return result

def topology(plan, gid, sid):
    check(isinstance(plan, dict) and set(plan) == {'id', 'mesh', 'subnet', 'sites'})
    check(plan['id'] == gid and type(plan['mesh']) is bool)
    sites = plan['sites']
    check(type(sites) is list and 2 <= len(sites) <= 128)
    vpn = network(plan['subnet'])
    nets = [USERS4]
    check(not vpn.overlaps(nets[0]))
    nets.append(vpn)
    nets6 = [USERS6, ipaddress.ip_network(tunnel6(gid, {'address': '0.0.0.0'}) + '/64')]
    identities, keys, addresses, endpoints = {gid}, set(), set(), set()
    outgoing, hubs, local = 0, [], None
    for site in sites:
        check(isinstance(site, dict) and families(site) in ('4', '6', '46'))
        family = families(site)
        extra = {'family', 'lan6'} if '6' in family else set()
        check(set(site) == extra | {
            'id', 'lan', 'address', 'hub', 'listen', 'host', 'port', 'access', 'devices', 'nat', 'key'})
        check(identifier(site['id']) not in identities)
        identities.add(site['id'])
        if site['id'] == sid:
            local = site
        lans = {}
        if '4' in family:
            lans[4] = network(site['lan'])
            check(not any(lans[4].overlaps(n) for n in nets))
            nets.append(lans[4])
        else:
            check(site['lan'] == '')
        if '6' in family:
            lans[6] = lan6(site['lan6'])
            check(not any(lans[6].overlaps(n) for n in nets6))
            nets6.append(lans[6])
        member(site['address'], vpn)
        check(site['address'] not in addresses)
        addresses.add(site['address'])
        check(all(type(site[k]) is bool for k in ('hub', 'listen', 'nat')))
        if site['hub']:
            hubs.append(site)
            check(site['listen'])
        check(type(site['port']) is int and 1 <= site['port'] <= 65535 and site['port'] not in (53, 51820))
        if site['listen']:
            public_host(site['host'])
            pair = (site['host'].lower(), site['port'])
            check(pair not in endpoints)
            endpoints.add(pair)
        else:
            check(site['host'] == '')
            outgoing += 1
        check(site['access'] in ('all', 'devices', 'none'))
        devices = site['devices']
        check(isinstance(devices, list) and len(devices) <= 64 and
              bool(devices) == (site['access'] == 'devices'))
        for device in devices:
            check(isinstance(device, str))
            version = 6 if ':' in device else 4
            check(version in lans)
            member(device, lans[version])
        check(len(devices) == len(set(devices)))
        if site['key'] != '':
            check(valid_key(site['key']) not in keys)
            keys.add(site['key'])
    check(local and local['key'])
    others = [s for s in sites if s is not local]
    if plan['mesh']:
        check(not hubs and outgoing <= 1)
    else:
        check(len(hubs) == 1 and all(set(families(s)) <= set(families(hubs[0])) for s in sites))
    if plan['mesh']:
        check(all(set(families(s)) & set(families(t)) for s in sites for t in sites))
    peers = ([(s, ranges(s, gid, local)) for s in others] if plan['mesh'] or local['hub'] else
             [(hubs[0], [prefix for s in others for prefix in ranges(s, gid, local)])])
    check(all(peer['key'] for peer, _ in peers))
    return local, peers

class RouteIndex:
    def __init__(self, prefixes):
        self.bounds = {4: ([], []), 6: ([], [])}
        for prefix in prefixes:
            net = ipaddress.ip_network(prefix)
            starts, ends = self.bounds[net.version]
            starts.append(int(net.network_address))
            ends.append(int(net.broadcast_address))
        for starts, ends in self.bounds.values():
            starts.sort()
            ends.sort()

    def overlaps(self, first, last):
        starts, ends = self.bounds[first.version]
        started = bisect_right(starts, int(last))
        finished = bisect_left(ends, int(first))
        return started > finished

    def __contains__(self, ip):
        return self.overlaps(ip, ip)

class SiteSystem(System):
    def select(self, gid):
        self.gid = identifier(gid)
        self.dev = 'ns' + gid[:12]
        self.marker = 'nito-s2s-' + gid
        self.table = 'nito_s2s_' + gid
        self.unit = self.marker + '.service'
        self.folder = self.path('etc/' + self.marker)
        self.service = self.path('etc/systemd/system/' + self.unit)
        self.identity = self.folder + '/identity'
        self.script = self.folder + '/service.py'
        self.plan = self.folder + '/plan.json'
        self.walls = self.folder + '/firewall.json'

    def directory(self, path, private=False):
        info = os.lstat(path)
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == self.owner and
              not info.st_mode & (0o077 if private else 0o022), 'Unsafe directory')

    @contextlib.contextmanager
    def guard(self, key):
        self.directory(self.path('run'))
        fd = os.open(self.path('run/nito-s2s-' + key + '.lock'),
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and
                  info.st_nlink == 1 and not info.st_mode & 0o077)
            fcntl.flock(fd, fcntl.LOCK_EX if key == 'service' else fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def read(self, path):
        if not os.path.lexists(path):
            return None
        info = os.lstat(path)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and info.st_nlink == 1 and
              not info.st_mode & (0o022 if path == self.service else 0o077) and info.st_size <= MAX_REQUEST,
              'Unsafe file')
        with open(path, 'rb') as f:
            return f.read()

    def write(self, path, data):
        exists = self.read(path) is not None
        if data is None:
            if exists:
                os.unlink(path)
            return
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, 'wb') as f:
                os.fchmod(fd, 0o644 if path == self.service else 0o600)
                f.write(data)
                f.flush()
                os.fsync(fd)
            if exists:
                os.replace(tmp, path)
            else:
                os.link(tmp, path)
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)

    def run_site(self, name, *args, data=None, optional=False):
        rc, out, _ = self.run([self.need(name), *args], data, 50 if name == 'systemctl' else 15)
        if rc and optional:
            return None
        check(rc == 0, name + ' ' + args[0])
        return out

    def ctl(self, *args, optional=False):
        return self.run_site('systemctl', *args, self.unit, optional=optional)

    def unit_data(self):
        interpreter = self.trusted(sys.executable)
        check(re.fullmatch(r'/[a-zA-Z0-9_.+/-]+', interpreter))
        cmd = interpreter + ' -I ' + self.script + ' ' + self.gid
        return ('[Unit]\nDescription=Nito Site-to-Site ' + self.gid +
                '\nWants=network-online.target\nAfter=network-online.target nss-lookup.target\n'
                '[Service]\nType=oneshot\nRemainAfterExit=yes\nUMask=0077\nLimitCORE=0\n'
                'TimeoutStartSec=40s\nTimeoutStopSec=30s\nExecStart=' + cmd + ' up\nExecStop=' +
                cmd + ' down\n[Install]\nWantedBy=multi-user.target\n').encode()

    def credentials(self, sid, create=False):
        data = self.read(self.identity)
        if data is None:
            if not create:
                return None, ''
            secret = self.run_site('wg', 'genkey').strip().decode('ascii')
            valid_key(secret)
        else:
            identity = json.loads(data)
            check(identity['id'] == sid, 'This server is linked to another site in this group.')
            secret = valid_key(identity['private'])
        public = valid_key(self.run_site('wg', 'pubkey', data=(secret + '\n').encode()).strip().decode('ascii'))
        if data is None:
            self.write(self.identity, encoded({'id': sid, 'private': secret}))
        return secret, public

    def links(self):
        return json.loads(self.run_site('ip', '-j', 'link', 'show'))

    def check_routes(self, local, peers, starting=False):
        devices = set()
        prefixes = [s for _, subnets in peers for s in subnets]
        if '4' in families(local):
            prefixes.append(local['address'] + '/32')
        if '6' in families(local):
            prefixes.append(tunnel6(self.gid, local) + '/128')
        targets = RouteIndex(prefixes)
        retries = 20 if starting else 0
        for version in families(local):
            v6 = version == '6'
            lan = lan6(local['lan6']) if v6 else network(local['lan'])
            while True:
                found = set()
                for link in json.loads(self.run_site('ip', '-j', '-' + version, 'address', 'show', 'up')):
                    if link == {}:
                        continue
                    name = link['ifname']
                    if name in ('lo', 'nito-wg0', self.dev) or re.fullmatch('ns[a-f0-9]{12}', name):
                        continue
                    for addr in link.get('addr_info', []):
                        if addr['family'] != ('inet6' if v6 else 'inet') or any(
                                addr.get(k) for k in ('tentative', 'dadfailed', 'deprecated')):
                            continue
                        if ipaddress.ip_interface(addr['local'] + '/' + str(addr['prefixlen'])).network == lan:
                            found.add(name)
                if found or not retries:
                    break
                retries -= 1
                time.sleep(0.5)
            check(len(found) == 1, 'No unique active interface matches the local network.')
            devices.update(found)
            for route in json.loads(self.run_site('ip', '-j', '-' + version, 'route', 'show', 'table', 'all')):
                dst = route.get('dst', 'default')
                if dst in ('default', '0.0.0.0/0', '::/0') or route.get('dev') == self.dev:
                    continue
                existing = ipaddress.ip_network(dst, strict=False)
                check(not targets.overlaps(existing.network_address, existing.broadcast_address),
                      'Route conflict: ' + str(existing))
        check(len(devices) == 1, 'No unique active interface matches the local network.')
        iface = devices.pop()
        check(re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', iface) and iface not in ('all', 'default'))
        client = getattr(self.client, 'ipv4_mapped', None) or self.client
        check(not client or client not in targets, 'SSH route conflict')
        for peer, _ in peers:
            if peer['listen']:
                try:
                    endpoint = ipaddress.ip_address(peer['host'])
                except ValueError:
                    continue
                check(endpoint not in targets, 'Endpoint route conflict')
        for row in self.run_site('wg', 'show', 'all', 'endpoints').decode().splitlines():
            fields = row.split('\t')
            peerless = fields[-1] == ''
            interfaces = fields[:-1] if peerless else fields[:-2]
            check(interfaces and all(re.fullmatch(r'[^/:\s]{1,15}', dev) for dev in interfaces))
            if peerless:
                continue
            name, _, endpoint = fields[-3:]
            if name == self.dev or endpoint == '(none)':
                continue
            host = endpoint.rsplit(':', 1)[0].strip('[]').split('%')[0]
            ip = ipaddress.ip_address(host)
            if ip.version == 6:
                ip = ip.ipv4_mapped or ip
            check(ip not in targets, 'Existing WireGuard endpoint route conflict')
        current = None
        for row in self.run_site('wg', 'show', 'all', 'listen-port').decode().splitlines():
            name, port = row.split()
            check(name == self.dev or int(port) != local['port'], 'UDP port in use')
            if name == self.dev:
                current = int(port)
        if current != local['port']:
            for path in ('proc/net/udp', 'proc/net/udp6'):
                with contextlib.suppress(FileNotFoundError):
                    with open(self.path(path), 'r') as f:
                        next(f, None)
                        for row in f:
                            port = int(row.split()[1].split(':')[-1], 16)
                            check(port != local['port'], 'UDP port in use')
        return iface

    def firewall(self, local, peers, iface):
        dev = '"' + self.dev + '"'
        lan = '"' + iface + '"'
        table = 'inet ' + self.table
        chain = 'add chain ' + table + ' '
        rule = 'add rule ' + table + ' '
        forward = rule + 'forward '
        nat = rule + 'postrouting '
        lines = ['create table ' + table + ' { comment "' + self.marker + '"; }',
                 chain + 'input { type filter hook input priority -5; policy accept; }',
                 chain + 'forward { type filter hook forward priority -5; policy accept; }',
                 chain + 'postrouting { type nat hook postrouting priority srcnat; policy accept; }']
        for version in families(local):
            v6 = version == '6'
            ip = ' ip6' if v6 else ' ip'
            address = tunnel6(self.gid, local) if v6 else local['address']
            subnet = local['lan6'] if v6 else local['lan']
            remote = [s for _, subnets in peers for s in subnets if (':' in s) == v6]
            if not remote:
                continue
            exported = published(local, version)
            destinations = '{ ' + ', '.join(remote) + ' }'
            allowed = '{ ' + ', '.join(exported) + ' }'
            outbound = 'iifname ' + lan + ' oifname ' + dev + ip + ' saddr ' + subnet
            inbound = 'iifname ' + dev + ' oifname ' + lan + ip + ' daddr '
            lines.append(rule + 'input iifname ' + dev + ip + ' daddr ' + address + ' accept')
            if local['hub']:
                lines.append(forward + 'iifname ' + dev + ' oifname ' + dev + ip + ' daddr ' + destinations + ' accept')
            lines.append(forward + inbound + subnet + ' ct state established,related accept')
            if exported:
                lines.append(forward + inbound + allowed + ' accept')
            lines.append(forward + outbound + ip + ' daddr ' + destinations + ' accept')
            if local['nat'] and exported:
                lines.append(nat + inbound + allowed + ' masquerade')
            if local['access'] != 'all':
                exclude = ip + ' saddr != ' + allowed if exported else ''
                lines.append(nat + outbound + exclude + ' masquerade')
        lines.extend([rule + 'input iifname ' + dev + ' drop',
                      forward + 'iifname ' + dev + ' drop', forward + 'oifname ' + dev + ' drop'])
        return ('\n'.join(lines) + '\n').encode()

    def forwarding(self, iface, value=None):
        check(re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', iface) and iface not in ('all', 'default', 'lo'))
        path = self.path('proc/sys/net/ipv4/conf/' + iface + '/forwarding')
        if value is None:
            with open(path, 'r') as f:
                return f.read().strip()
        with open(path, 'w') as f:
            f.write(value + '\n')

    def global_forwarding(self):
        with open(self.path('proc/sys/net/ipv4/ip_forward'), 'r') as f:
            return f.read().strip() == '1'

    def lan_forward(self, iface=None):
        path = self.path('run/nito-s2s-forward.json')
        state = json.loads(self.read(path) or b'{}')
        if iface:
            if iface not in state:
                state[iface] = {'previous': self.forwarding(iface), 'groups': []}
            item = state[iface]
            check(self.gid not in item['groups'])
            item['groups'].append(self.gid)
            self.write(path, encoded(state))
            if self.forwarding(iface) != '1':
                self.forwarding(iface, '1')
        else:
            if not any(self.gid in entry['groups'] for entry in state.values()):
                return
            for name in list(state):
                entry = state[name]
                if self.gid not in entry['groups']:
                    continue
                entry['groups'].remove(self.gid)
                if not entry['groups']:
                    if entry['previous'] == '0' and not self.global_forwarding():
                        with contextlib.suppress(FileNotFoundError):
                            self.forwarding(name, '0')
                    del state[name]
            self.write(path, encoded(state) if state else None)

    def exists(self):
        for link in self.links():
            if link['ifname'] == self.dev:
                check(link.get('ifalias') == self.marker, 'Interface name in use')
                return True
        return False

    def has_table(self):
        tables = self.run_site('nft', 'list', 'tables').decode().splitlines()
        if 'table inet ' + self.table not in tables:
            return False
        listing = self.run_site('nft', 'list', 'table', 'inet', self.table)
        check(('comment "' + self.marker + '"').encode() in listing, 'Firewall table name in use')
        return True

    def down(self):
        if self.exists():
            self.run_site('ip', 'link', 'delete', 'dev', self.dev)
        if self.has_table():
            self.run_site('nft', 'delete', 'table', 'inet', self.table)
        self.lan_forward()

    def site_firewall(self, local=None, iface=None):
        old = json.loads(self.read(self.walls) or b'{}')
        kept, ok = [], True
        kind, active = 'none', False
        if local and (self.tool('ufw') or self.tool('firewall-cmd')):
            with contextlib.suppress(Error, OSError):
                kind, active = self.firewall_kind()
        wanted = []
        if local and active and kind in ('ufw', 'firewalld'):
            pairs = [(iface, self.dev), (self.dev, iface)] + ([(self.dev, self.dev)] if local['hub'] else [])
            if kind == 'ufw':
                wanted = ([['ufw', 'allow %d/udp' % local['port']]] if local['listen'] else []) + [
                    ['ufw', 'route allow in on %s out on %s' % pair] for pair in pairs]
            else:
                tool = self.need('firewall-cmd')
                zone = self.firewalld_zone(tool) if local['listen'] else None
                if local['listen'] and zone is None:
                    ok = False
                lan = self.text([tool, '--get-zone-of-interface=' + iface], 30)[1].strip()
                if not ZONE_NAME.fullmatch(lan):
                    lan = self.text([tool, '--get-default-zone'], 30)[1].strip()
                wanted = ([['port', zone, '%d/udp' % local['port']]] if zone else []) + [['interface', self.dev]]
                wanted += [['ingress', lan]] if ZONE_NAME.fullmatch(lan) and lan != S2S_ZONE else []
                ok = ok and len(wanted) == 1 + bool(zone) + 1
        try:
            for entry in wanted:
                if entry in old.get('added', []):
                    kept.append(entry)
                    if not self.wall_present(kind, entry) and not self.wall_add(kind, entry):
                        ok = False
                elif not self.wall_present(kind, entry):
                    if self.wall_add(kind, entry):
                        kept.append(entry)
                    else:
                        ok = False
            for entry in reversed(old.get('added', [])):
                if entry not in kept and not self.wall_shared(entry):
                    self.wall_remove(old.get('kind'), entry)
        finally:
            self.write(self.walls, encoded({'kind': kind, 'added': kept}) if kept else None)
        return ok

    def firewalld_zone(self, tool):
        zones = [line.split()[0] for line in self.text([tool, '--get-active-zones'])[1].splitlines() if line.strip() and not line[0].isspace()]
        zones = [zone for zone in zones if ZONE_NAME.fullmatch(zone)]
        if len(zones) == 1:
            return zones[0]
        server = self.login.get('server', '') if isinstance(self.login.get('server', ''), str) else ''
        if server and self.tool('ip'):
            for line in self.text([self.tool('ip'), '-o', 'addr', 'show'])[1].splitlines():
                parts = line.split()
                if len(parts) > 3 and parts[3].split('/')[0] == server:
                    zone = self.text([tool, '--get-zone-of-interface=' + parts[1]])[1].strip()
                    if ZONE_NAME.fullmatch(zone):
                        return zone
        zone = self.text([tool, '--get-default-zone'])[1].strip()
        return zone if ZONE_NAME.fullmatch(zone) else None

    def wall_shared(self, entry):
        for name in os.listdir(self.path('etc')):
            if name.startswith('nito-s2s-') and name != self.marker:
                with contextlib.suppress(Exception):
                    path = self.path('etc/' + name + '/firewall.json')
                    if entry in json.loads(self.read(path) or b'{}').get('added', []):
                        return True
        return False

    def wall_present(self, kind, entry):
        if kind == 'ufw':
            listed = self.text([self.need('ufw'), 'show', 'added'], 30)[1].splitlines()
            return 'ufw ' + entry[1] in [line.strip() for line in listed]
        tool = self.need('firewall-cmd')
        if entry[0] == 'port':
            return self.text([tool, '--zone=' + entry[1], '--query-port=' + entry[2]], 30)[0] == 0
        if entry[0] == 'interface':
            return self.text([tool, '--get-zone-of-interface=' + entry[1]], 30)[1].strip() == S2S_ZONE
        return self.text([tool, '--policy=' + S2S_POLICY, '--query-ingress-zone=' + entry[1]], 30)[0] == 0

    def wall_add(self, kind, entry):
        if kind == 'ufw':
            return self.text([self.need('ufw')] + entry[1].split(), 30)[0] == 0
        tool = self.need('firewall-cmd')
        if entry[0] != 'port' and not self.wall_objects(tool):
            return False
        option = {'port': ['--zone=' + entry[1], '--add-port=' + entry[-1]],
                  'interface': ['--zone=' + S2S_ZONE, '--change-interface=' + entry[1]],
                  'ingress': ['--policy=' + S2S_POLICY, '--add-ingress-zone=' + entry[1]]}[entry[0]]
        return all(self.text([tool] + extra + option, 30)[0] == 0 for extra in ([], ['--permanent']))

    def wall_remove(self, kind, entry):
        if kind == 'ufw':
            words = entry[1].split()
            self.text([self.need('ufw')] + (['route', 'delete'] + words[1:] if words[0] == 'route' else ['delete'] + words), 30)
            return
        tool = self.need('firewall-cmd')
        option = {'port': ['--zone=' + entry[1], '--remove-port=' + entry[-1]],
                  'interface': ['--zone=' + S2S_ZONE, '--remove-interface=' + entry[1]],
                  'ingress': ['--policy=' + S2S_POLICY, '--remove-ingress-zone=' + entry[1]]}[entry[0]]
        for extra in ([], ['--permanent']):
            self.text([tool] + extra + option, 30)

    def wall_objects(self, tool):
        code, policies, error = self.text([tool, '--permanent', '--get-policies'], 30)
        zones = self.text([tool, '--permanent', '--get-zones'], 30)[1].split()
        if code:
            return False
        if S2S_ZONE in zones and S2S_POLICY in policies.split():
            return True
        if not any(self.covers('firewalld', rule) for rule in self.firewall_rules('firewalld', True)):
            return False
        steps = ([] if S2S_ZONE in zones else [['--new-zone=' + S2S_ZONE], ['--zone=' + S2S_ZONE, '--set-target=ACCEPT']])
        steps += [] if S2S_POLICY in policies.split() else [
            ['--new-policy=' + S2S_POLICY], ['--policy=' + S2S_POLICY, '--set-target=ACCEPT'],
            ['--policy=' + S2S_POLICY, '--add-egress-zone=' + S2S_ZONE]]
        if not all(self.text([tool, '--permanent'] + step, 30)[0] == 0 for step in steps):
            return False
        return self.text([tool, '--reload'], 60)[0] == 0

    def endpoints(self, plan, peers):
        listeners = [peer for peer, _ in peers if peer['listen']]
        if not listeners:
            return {}
        prefixes = [s for _, subnets in peers for s in subnets]
        prefixes.extend([plan['subnet'], tunnel6(self.gid, {'address': '0.0.0.0'}) + '/64'])
        targets = RouteIndex(prefixes)
        endpoints = {}
        for peer in listeners:
            try:
                answers = socket.getaddrinfo(peer['host'], peer['port'], socket.AF_UNSPEC, socket.SOCK_DGRAM)
            except socket.gaierror:
                answers = []
            check(answers, 'DNS (' + peer['host'] + ')')
            candidates = []
            for answer in sorted(answers, key=lambda a: a[0] != socket.AF_INET):
                host = answer[4][0]
                if '%' in host:
                    continue
                ip = ipaddress.ip_address(host)
                if endpoint_ip(ip) and ip not in targets and str(ip) not in candidates:
                    candidates.append(str(ip))
            check(candidates, 'Endpoint route conflict')
            endpoint = candidates[0]
            if len(candidates) > 1:
                for host in candidates:
                    if self.run_site('ip', 'route', 'get', host, optional=True):
                        endpoint = host
                        break
            endpoints[peer['id']] = '[' + endpoint + ']' if ':' in endpoint else endpoint
        return endpoints

    def up(self):
        self.directory(self.folder, True)
        config = json.loads(self.read(self.plan))
        sid = identifier(config['site'])
        local, peers = topology(config['plan'], self.gid, sid)
        secret, public = self.credentials(sid)
        check(public == local['key'])
        check(not self.exists() and not self.has_table(), 'Network already exists')
        iface = self.check_routes(local, peers, starting=True)
        rules = self.firewall(local, peers, iface)
        self.run_site('nft', '-c', '-f', '-', data=rules)
        wg = ['[Interface]', 'PrivateKey = ' + secret, 'ListenPort = ' + str(local['port'])]
        routes = []
        endpoints = self.endpoints(config['plan'], peers)
        for peer, prefixes in peers:
            wg.extend(['[Peer]', 'PublicKey = ' + peer['key'], 'AllowedIPs = ' + ','.join(prefixes)])
            if peer['listen']:
                endpoint = endpoints[peer['id']]
                wg.extend(['Endpoint = ' + endpoint + ':' + str(peer['port']), 'PersistentKeepalive = 25'])
            routes.extend('route add ' + prefix + ' dev ' + self.dev + ' src ' +
                          (tunnel6(self.gid, local) if ':' in prefix else local['address']) for prefix in prefixes)
        self.run_site('ip', 'link', 'add', 'dev', self.dev, 'type', 'wireguard')
        try:
            self.run_site('ip', 'link', 'set', 'dev', self.dev, 'alias', self.marker)
        except Exception:
            self.run_site('ip', 'link', 'delete', 'dev', self.dev)
            raise
        try:
            self.run_site('wg', 'setconf', self.dev, '/dev/stdin', data=('\n'.join(wg) + '\n').encode())
            if '4' in families(local):
                self.run_site('ip', 'address', 'add', local['address'] + '/32', 'dev', self.dev)
            if '6' in families(local):
                self.run_site('ip', '-6', 'address', 'add', tunnel6(self.gid, local) + '/128', 'dev', self.dev, 'nodad')
            self.run_site('nft', '-f', '-', data=rules)
            self.run_site('ip', 'link', 'set', 'dev', self.dev, 'mtu', '1380', 'up')
            self.run_site('ip', '-batch', '-', data=('\n'.join(routes) + '\n').encode())
            if '4' in families(local):
                self.forwarding(self.dev, '1')
                self.lan_forward(iface)
            if '6' in families(local):
                vpn_forward6(self.path('proc/sys/net/ipv6/conf'), [self.dev, iface])
        except Exception:
            self.down()
            raise

    def deployment(self):
        unit = self.read(self.service)
        if unit is not None:
            check(unit == self.unit_data(), 'Unexpected service definition')
        old = [unit, self.read(self.script), self.read(self.plan)]
        check(all(old) or all(v is None for v in old), 'Incomplete service configuration')
        active = self.ctl('is-active', optional=True) is not None
        enabled = self.ctl('is-enabled', optional=True) is not None
        check(unit or not (active or enabled), 'Service name in use')
        if unit:
            check(self.ctl('show', '--property=FragmentPath', '--value').decode().strip() == self.service and
                  not self.ctl('show', '--property=DropInPaths', '--value').strip(), 'Unexpected service path')
        return old, active, enabled

    def deploy(self, action, old, active, enabled):
        paths = (self.service, self.script, self.plan)
        install = action['kind'] == 'activate'
        new = [self.unit_data(), source_code().encode(), encoded({'site': action['site'], 'plan': action['plan']})] if install else [None] * 3
        try:
            if active:
                self.ctl('stop')
                check(not self.exists() and not self.has_table(), 'Check the previous service on the server.')
            if enabled and not install:
                self.ctl('disable')
            for path, data in zip(paths, new):
                self.write(path, data)
            self.run_site('systemctl', 'daemon-reload')
            if install:
                self.deployment()
                self.ctl('enable')
                self.ctl('start')
                self.ctl('is-active')
                check(self.exists() and self.has_table(), 'Missing network')
        except Exception:
            try:
                if install and self.read(self.service) == new[0]:
                    self.ctl('stop', optional=True)
                    if not enabled:
                        self.ctl('disable', optional=True)
                for path, data in zip(paths, old):
                    self.write(path, data)
                self.run_site('systemctl', 'daemon-reload')
                if enabled:
                    self.ctl('enable')
                if active:
                    self.ctl('start')
            except Exception:
                fail(FAILED, 'invalid', 'Check the previous service on the server.')
            raise

    def missing_packages(self):
        missing = [name for name in ('wg', 'ip', 'nft', 'systemctl') if not self.tool(name)]
        if not os.path.isdir(self.path('run/systemd/system')):
            missing.append('systemd')
        if not missing or 'systemd' in missing or 'systemctl' in missing:
            return missing, '', [], []
        try:
            manager, tool = self.package_manager()
        except Error:
            return missing, '', [], []
        if manager not in ('apt', 'dnf', 'yum', 'microdnf', 'zypper', 'pacman', 'emerge'):
            return missing, '', [], []
        packages = {'wg': 'wireguard-tools', 'nft': 'nftables',
                    'ip': 'iproute' if manager in ('dnf', 'yum', 'microdnf') else 'iproute2'}
        if manager == 'emerge':
            packages = {'wg': 'net-vpn/wireguard-tools', 'nft': 'net-firewall/nftables', 'ip': 'sys-apps/iproute2'}
        flags = {'apt': ['-y', 'install'], 'pacman': ['-S', '--needed', '--noconfirm'],
                 'zypper': ['--non-interactive', 'install'],
                 'emerge': ['--ask=n', '--quiet-build=y', '--color=n', '--nospinner', '--noreplace']}.get(manager, ['-y', 'install'])
        names = [packages[item] for item in missing]
        return missing, manager, [tool] + flags + names, names

    def site_state(self, request):
        missing, manager, args, names = self.missing_packages()
        job = self.job() if missing or request.get('watchInstall') is True else None
        busy = bool(job and job['running'])
        state = dict(ok=True, topic='site', missing=missing, packages=names, busy=busy)
        if request.get('watchInstall') is True and job and job['kind'] == 'package':
            state['job'] = job
        return self.sealed(state, missing, manager, args, busy)

    def install_tools(self, request):
        check(request['op'] == 'apply' and request['action'] == {'kind': 'install'})
        state = self.site_state(request)
        if state['snapshot'] != request.get('snapshot'):
            fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'changed')
        if state['busy']:
            fail('An update is already running on this server.', 'refused')
        missing, manager, args, names = self.missing_packages()
        check(names and names == state['packages'] and missing == state['missing'])
        holder = self.holder(manager)
        if self.manager_busy(manager) and not holder and not self.waits(manager, args[0]):
            fail('The package manager is busy on this server. Try again later.', 'refused')
        self.package_job(manager, 'package', args, holder)
        return self.site_state({'watchInstall': True})

    def handle(self, request):
        check(request.get('op') in ('inspect', 'apply') and request.get('topic') == 'site')
        state = {'ok': True, 'topic': 'site'}
        if 'action' not in request:
            check(request['op'] == 'inspect')
            return self.site_state(request)
        action = request['action']
        check(isinstance(action, dict))
        kind = action.get('kind')
        if kind == 'install':
            return self.install_tools(request)
        check(kind in ('prepare', 'activate', 'stop'))
        check(set(action) == {'kind', 'group', 'site', 'key'} | ({'plan'} if kind == 'activate' else set()))
        self.select(action['group'])
        sid = identifier(action['site'])
        check(sid != self.gid)
        for directory in ('etc', 'etc/systemd', 'etc/systemd/system', 'run/systemd/system'):
            self.directory(self.path(directory))
        with self.guard('manage'):
            if os.path.lexists(self.folder):
                self.directory(self.folder, True)
            _, public = self.credentials(sid)
            old, active, enabled = self.deployment()
            check(public or not old[0], 'Missing server key')
            if kind == 'prepare':
                check(action['key'] == '')
            else:
                check(public and public == valid_key(action['key']), 'Server key mismatch')
            if kind == 'activate':
                local, peers = topology(action['plan'], self.gid, sid)
                check(local['key'] == public)
                state['interface'] = self.check_routes(local, peers)
                check(self.exists() == active and self.has_table() == active, 'Check the existing network.')
                if not active:
                    self.run_site('nft', '-c', '-f', '-', data=self.firewall(local, peers, state['interface']))
            if kind == 'stop':
                check(old[0], 'This site is not installed.')
                check(self.exists() == active and self.has_table() == active, 'Check the existing network.')
            state.update(active=active, installed=bool(old[0]), key=public)
            self.sealed(state, action, public, active, enabled, state.get('interface'),
                        [hashlib.sha256(v or b'').hexdigest() for v in old])
            if request['op'] == 'inspect':
                return state
            if request.get('snapshot') != state['snapshot']:
                fail('The server changed since it was shown. Nito read it again; check and repeat the change.', 'invalid')
            if kind == 'prepare':
                if not os.path.exists(self.folder):
                    os.mkdir(self.folder, 0o700)
                state['key'] = self.credentials(sid, True)[1]
            else:
                if kind == 'activate' and active:
                    self.endpoints(action['plan'], peers)
                self.deploy(action, old, active, enabled)
                state['installed'] = state['active'] = kind == 'activate'
                state['firewallWarning'] = not self.site_firewall(
                    *((local, state['interface']) if kind == 'activate' else ()))
            return state

System = SiteSystem
if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[2] in ('up', 'down') and os.geteuid() == 0:
        os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        service = SiteSystem({})
        service.select(sys.argv[1])
        with service.guard('service'):
            if sys.argv[2] == 'up':
                service.up()
            else:
                service.down()
    else:
        main()
