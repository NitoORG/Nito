import contextlib
import datetime
import tempfile
import socket

TOPICS = ('wireguard',)
WG_DIR = 'etc/nito-wireguard'
WG_UNIT = 'nito-wireguard.service'
WG_DNS = 'nito-wireguard-dns.service'
WG_DEV = 'nito-wg0'
WG_NET = '10.77.0.'
WG6 = 'fd77:6e69:746f::'
WG6_NET = ipaddress.ip_network(WG6 + '/64')
WG_TABLE = 'nito_wg0'
WG_CONFIG = 'state.json'
WG_FORWARD = 'run/nito-wireguard-forward'
WG_FORWARD6 = 'run/nito-wireguard-forward6'
WG_ROUTERS = ('wireguard', 'bridge', 'veth', 'vxlan', 'geneve', 'tun', 'ipip', 'gre', 'macvlan', 'ipvlan', 'vrf')
WG_ERROR = 'The server operation could not be completed safely.'
WG_INVALID = 'The server management request is invalid.'

def month():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m')

def blocked(peer):
    return bool(peer['limit'] and peer['rx'] + peer['tx'] >= peer['limit'] * (1 << 30))

def account(data, counters, now):
    if data['month'] > now:
        fail(WG_ERROR, 'refused')
    rollover = data['month'] != now
    for peer in data['peers']:
        if rollover:
            peer['rx'] = peer['tx'] = 0
        values = counters.get(peer['key'], (0, 0))
        for field, value in zip(('rx', 'tx'), values):
            old = peer['last_' + field]
            if not rollover:
                peer[field] += value - old if value >= old else value
            peer['last_' + field] = value
    data['month'] = now

def peer6(peer):
    ip = ipaddress.IPv4Address(peer['ip'])
    if ip not in ipaddress.ip_network('10.77.0.0/24') or not 2 <= ip.packed[-1] <= 254:
        fail(WG_INVALID, 'refused')
    return WG6 + format(ip.packed[-1], 'x')

def known_service(old, new):
    if old == new:
        return True
    marker = b"__name__=_nito_entry\n"
    prefix, _, body = old.partition(marker)
    current, _, topic = new.partition(marker)
    packed = re.compile(br"base64\.b64decode\(b'([A-Za-z0-9+/=]+)'\)")
    previous, expected = packed.search(prefix), packed.search(current)
    if (not previous or not expected or prefix[:previous.start(1)] != current[:expected.start(1)]
            or prefix[previous.end(1):] != current[expected.end(1):]):
        return False

    def unpack(match):
        decoder = zlib.decompressobj()
        base = decoder.decompress(base64.b64decode(match[1], validate=True), 144 * 1024)
        if not decoder.eof or decoder.unused_data:
            fail(WG_ERROR, 'refused', 'service.py')
        return base

    try:
        base = unpack(previous)
        if body == topic:
            return base == unpack(expected)
        return (hashlib.sha256(body).hexdigest(), hashlib.sha256(base).hexdigest()) in {
            ('e50204ae72bdd17be1f9fb2d7f991de8bcc5ace3ba94d0c9138b58d3e42dab9a',
             '4e4b8a010fc505ff70559782f39fb1f71ddeba7c3913769b8ee5d5e4cf5c6ab6'),
            ('d5e4f2c14d58ddfcce294fcf5f81d74c2c73238a83d072a12a0f7db2497cf544',
             'd995dcb43cf0097dfe6474fc7f4e05a417d076bd037b381a65688309a1b24de3'),
            ('086d612f8dc5d1c32c06530ecd3bd04fd8c9bcb94c7de93495af72423ba97663',
             'd995dcb43cf0097dfe6474fc7f4e05a417d076bd037b381a65688309a1b24de3')}
    except (ValueError, zlib.error):
        return False

def modify(data, action):
    kind = action.get('kind')
    peers = data['peers']
    peer = next((p for p in peers if p['key'] == action.get('previous')), None)
    if kind not in ('add', 'rotate', 'remove', 'limit') or (kind != 'add' and not peer):
        fail(WG_INVALID, 'refused')
    if kind == 'remove':
        peers.remove(peer)
        return
    if kind in ('add', 'limit'):
        limit = action.get('limit')
        if type(limit) is not int or not 0 <= limit <= 1000000:
            fail(WG_INVALID, 'refused')
        if kind == 'limit':
            peer['limit'] = limit
            return
    family = action.get('family', peer.get('family', '4') if kind == 'rotate' else '4')
    if family not in ('4', '6', '46') or ('6' in family and data.get('ipv6') is not True):
        fail(WG_INVALID, 'refused')
    key = action.get('key')
    if not isinstance(key, str) or not re.fullmatch('[A-Za-z0-9+/]{43}=', key):
        fail(WG_INVALID, 'refused')
    raw = base64.b64decode(key, validate=True)
    if (not any(raw) or base64.b64encode(raw).decode() != key or key == data['public']
            or any(p['key'] == key for p in peers)):
        fail(WG_INVALID, 'refused')
    if kind == 'add':
        name = action.get('name')
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,47}', name)
                or name != name.strip() or type(action.get('full')) is not bool):
            fail(WG_INVALID, 'refused')
        if any(name.casefold() == p['name'].casefold() for p in peers):
            fail('This name is already in use.', 'refused')
        number = next((i for i in range(2, 255) if all(p['ip'] != WG_NET + str(i) for p in peers)), None)
        if number is None:
            fail('The VPN address pool is full.', 'refused')
        peer = dict(name=name, ip=WG_NET + str(number), full=action['full'], rx=0, tx=0, limit=limit)
        peers.append(peer)
    if family == '4':
        peer.pop('family', None)
    else:
        peer['family'] = family
    peer.update(key=key, last_rx=0, last_tx=0)

class WireSystem(System):
    def wg_run(self, tool, *args, data=None):
        code, out, err = self.run([self.need(tool)] + list(args), data, 20)
        if code:
            fail(WG_ERROR, 'refused', tool)
        return out.strip()

    def folder(self):
        return self.path(WG_DIR)

    def unit(self):
        return self.path('etc/systemd/system/' + WG_UNIT)

    def trusted_file(self, path, directory=False):
        info = os.lstat(path)
        if (info.st_uid != self.owner or info.st_mode & (0o077 if directory else 0o022)
                or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))):
            fail(WG_ERROR)

    @contextlib.contextmanager
    def guard(self, kind):
        parent = self.path('run') if kind == 'control' else self.folder()
        fd = os.open(os.path.join(parent, 'nito-wireguard-' + kind + '.lock'),
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if os.fstat(fd).st_uid != self.owner or not stat.S_ISREG(os.fstat(fd).st_mode):
                fail(WG_ERROR)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def store(self, path, content, new=False):
        parent = os.path.dirname(path)
        fd, temporary = tempfile.mkstemp(dir=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            if new:
                os.link(temporary, path)
            else:
                os.replace(temporary, path)
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def read(self):
        path = os.path.join(self.folder(), WG_CONFIG)
        self.trusted_file(self.folder(), True)
        self.trusted_file(path)
        with open(path, 'rb') as stream:
            return json.load(stream)

    def save(self, data):
        self.store(os.path.join(self.folder(), WG_CONFIG), encoded(data))

    def dns_unit(self):
        return self.path('etc/systemd/system/' + WG_DNS)

    def dns_service(self, ipv6=False):
        dns, nft = self.need('dnsmasq'), self.need('nft')
        if not all(re.fullmatch(r'/[A-Za-z0-9_./-]+', path) for path in (dns, nft)):
            fail(WG_ERROR)
        guard = ('add chain inet nito_wg0 dns_guard { type filter hook input priority -12; policy accept; }; '
                 'flush chain inet nito_wg0 dns_guard; '
                 'add rule inet nito_wg0 dns_guard iifname != "nito-wg0" ip daddr 10.77.0.1 udp dport 53 drop; '
                 'add rule inet nito_wg0 dns_guard iifname != "nito-wg0" ip daddr 10.77.0.1 tcp dport 53 drop')
        listen = '10.77.0.1'
        if ipv6:
            listen += ',' + WG6 + '1'
            for proto in ('tcp', 'udp'):
                guard += ('; add rule inet nito_wg0 dns_guard iifname != "nito-wg0" ip6 daddr ' +
                          WG6 + '1 ' + proto + ' dport 53 drop')
        return ('[Unit]\nDescription=Nito WireGuard DNS\nBindsTo=nito-wireguard.service\n'
                'PartOf=nito-wireguard.service\nAfter=nito-wireguard.service\n'
                '[Service]\nType=exec\nDynamicUser=yes\nNoNewPrivileges=yes\n'
                'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
                'CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n'
                'ExecStartPre=+' + nft + " '" + guard + "'\n"
                'ExecStart=' + dns + ' --keep-in-foreground --conf-file= --pid-file= --no-hosts'
                ' --bind-interfaces --listen-address=' + listen + ' --resolv-file=/etc/resolv.conf'
                ' --cache-size=0 --dns-loop-detect\n'
                '[Install]\nWantedBy=nito-wireguard.service\n').encode()

    def dns_owned(self):
        path = self.dns_unit()
        if not os.path.lexists(path):
            return False
        self.trusted_file(path)
        unit = self.dns_service(self.read().get('ipv6', False))
        with open(path, 'rb') as stream:
            return stream.read(len(unit) + 1) == unit

    def dns_switch(self, enable):
        path = self.dns_unit()
        owned = self.dns_owned()
        if not owned and (not enable or os.path.lexists(path)):
            fail(WG_ERROR, 'refused', WG_DNS)
        if not enable:
            self.wg_run('systemctl', 'disable', '--now', WG_DNS)
            return
        with open(self.path('etc/resolv.conf'), encoding='ascii', errors='ignore') as stream:
            servers = [line.split()[1] for line in stream.read(65536).splitlines()
                       if len(line.split()) >= 2 and line.split()[0] == 'nameserver']
        try:
            addresses = [ipaddress.ip_address(name.split('%')[0]) for name in servers]
        except ValueError:
            addresses = []
        if not addresses or any(str(ip) in ('10.77.0.1', WG6 + '1') or ip.is_unspecified or ip.is_multicast for ip in addresses):
            fail(WG_ERROR, 'refused', '/etc/resolv.conf')
        if not owned:
            code, state, _ = self.text([self.need('systemctl'), 'show', '-p', 'LoadState', '--value', WG_DNS])
            if code not in (0, 4) or state.strip() != 'not-found':
                fail(WG_ERROR, 'refused', WG_DNS)
            self.store(path, self.dns_service(self.read().get('ipv6', False)), True)
        try:
            self.wg_run('systemctl', 'daemon-reload')
            self.wg_run('systemctl', 'start', WG_DNS)
            time.sleep(0.3)
            self.wg_run('systemctl', 'is-active', '--quiet', WG_DNS)
            self.wg_run('systemctl', 'enable', WG_DNS)
        except Exception:
            self.text([self.need('systemctl'), 'stop', WG_DNS])
            if not owned and self.dns_owned():
                self.text([self.need('systemctl'), 'disable', WG_DNS])
                os.unlink(path)
                self.text([self.need('systemctl'), 'daemon-reload'])
            raise

    def handshakes(self):
        code, output, _ = self.text([self.need('wg'), 'show', WG_DEV, 'latest-handshakes'])
        result = {}
        if code == 0:
            for line in output.splitlines():
                words = line.split()
                if len(words) == 2 and re.fullmatch(r'[0-9]{1,11}', words[1]):
                    result[words[0]] = int(words[1])
        return result

    def packages(self, dns=False):
        manager, tool = self.package_manager()
        if manager not in ('apt', 'dnf', 'yum', 'zypper', 'pacman', 'microdnf', 'emerge'):
            fail('A required server program is unavailable.', 'unsupported', 'wireguard-tools, nftables, iproute2')
        packages = ['wireguard-tools', 'nftables', 'iproute' if manager in ('dnf', 'yum', 'microdnf') else 'iproute2']
        if dns:
            packages = ['dnsmasq-base' if manager == 'apt' else 'dnsmasq']
        if manager == 'emerge':
            packages = [{'wireguard-tools': 'net-vpn/wireguard-tools', 'nftables': 'net-firewall/nftables', 'iproute2': 'sys-apps/iproute2',
                         'dnsmasq': 'net-dns/dnsmasq'}[name] for name in packages]
        flags = {'apt': ['-y', 'install'], 'pacman': ['-S', '--needed', '--noconfirm'],
                 'zypper': ['--non-interactive', 'install'],
                 'emerge': ['--ask=n', '--quiet-build=y', '--color=n', '--nospinner', '--noreplace']}.get(manager, ['-y', 'install'])
        return manager, [tool] + flags + packages

    def unit_data(self):
        python = trusted_program(sys.executable)
        if not re.fullmatch(r'/[A-Za-z0-9_./-]+', python):
            fail(WG_ERROR)
        return ('[Unit]\nDescription=Nito WireGuard\nAfter=network-online.target\nWants=network-online.target\n'
                '[Service]\nType=notify\nExecStart=' + python + ' -I /etc/nito-wireguard/service.py --serve\n'
                'TimeoutStartSec=30\nRestart=on-failure\nRestartSec=10\nUMask=0077\nLimitCORE=0\nNoNewPrivileges=true\n'
                '[Install]\nWantedBy=multi-user.target\n').encode()

    def check6(self):
        client = getattr(self.client, 'ipv4_mapped', None) or self.client
        if client and (client in WG6_NET or client in ipaddress.ip_network('10.77.0.0/24')):
            fail(WG_ERROR, 'refused', 'SSH route conflict')
        if not os.path.isdir(self.path('proc/sys/net/ipv6/conf')):
            fail(WG_ERROR, 'refused', 'IPv6')
        for line in self.wg_run('wg', 'show', 'all', 'endpoints').decode().splitlines():
            endpoint = line.split('\t')[-1]
            if endpoint.startswith('[') and ipaddress.IPv6Address(endpoint[1:].split(']')[0].split('%')[0]) in WG6_NET:
                fail(WG_ERROR, 'refused', 'Existing WireGuard endpoint route conflict')
        for route in json.loads(self.wg_run('ip', '-j', '-6', 'route', 'show', 'table', 'all')):
            dst = route.get('dst', 'default')
            if dst not in ('default', '::/0') and ipaddress.IPv6Network(dst, strict=False).overlaps(WG6_NET):
                fail(WG_ERROR, 'refused', 'IPv6 route conflict')

    def enable6(self, before):
        if before['ipv6']:
            fail(WG_INVALID, 'refused')
        self.check6()
        script = self.folder() + '/service.py'
        self.trusted_file(self.folder() + '/server.key')
        with open(self.unit(), 'rb') as stream:
            if stream.read(4096) != self.unit_data():
                fail(WG_ERROR, 'refused', WG_UNIT)
        paths = [(WG_UNIT, self.unit())]
        dns = os.path.lexists(self.dns_unit())
        if dns:
            if not self.dns_owned():
                fail(WG_ERROR, 'refused', WG_DNS)
            paths.append((WG_DNS, self.dns_unit()))
        for name, path in paths:
            if (self.wg_run('systemctl', 'show', '--property=FragmentPath', '--value', name).decode() != path or
                    self.wg_run('systemctl', 'show', '--property=DropInPaths', '--value', name)):
                fail(WG_ERROR, 'refused', name)
        with open(script, 'rb') as stream:
            old = stream.read(144 * 1024)
        new = source_code().encode()
        if not known_service(old, new):
            fail(WG_ERROR, 'refused', 'service.py')
        active = before['active']
        if active:
            self.wg_run('systemctl', 'stop', WG_UNIT)
        try:
            with self.guard('data'):
                data = self.read()
                self.store(script, new)
                if dns:
                    self.store(self.dns_unit(), self.dns_service(True))
                self.save(dict(data, ipv6=True))
            if dns:
                self.wg_run('systemctl', 'daemon-reload')
            if active:
                self.wg_run('systemctl', 'start', WG_UNIT)
                if before['dnsActive']:
                    self.wg_run('systemctl', 'start', WG_DNS)
                    time.sleep(0.3)
                    self.wg_run('systemctl', 'is-active', '--quiet', WG_DNS)
        except Exception:
            if active:
                self.wg_run('systemctl', 'stop', WG_UNIT)
            with self.guard('data'):
                data = self.read()
                data.pop('ipv6', None)
                self.save(data)
                self.store(script, old)
                if dns:
                    self.store(self.dns_unit(), self.dns_service())
            if dns:
                self.wg_run('systemctl', 'daemon-reload')
            if active:
                self.wg_run('systemctl', 'start', WG_UNIT)
            raise

    def update_service(self):
        script = self.folder() + '/service.py'
        self.trusted_file(script)
        with open(script, 'rb') as stream:
            old = stream.read(144 * 1024)
        new = source_code().encode()
        if old != new and known_service(old, new):
            with self.guard('data'):
                self.store(script, new)

    def setup(self):
        if os.path.lexists(self.folder()) or os.path.lexists(self.unit()):
            fail(WG_ERROR, 'refused')
        code, state, _ = self.text([self.need('systemctl'), 'show', '-p', 'LoadState', '--value', WG_UNIT])
        if code not in (0, 4) or state.strip() != 'not-found':
            fail(WG_ERROR, 'refused')
        secret = self.wg_run('wg', 'genkey')
        public = self.wg_run('wg', 'pubkey', data=secret + b'\n').decode('ascii')
        unit = self.unit_data()
        os.mkdir(self.folder(), 0o700)
        created = []
        try:
            for path, content in [('server.key', secret + b'\n'), ('service.py', source_code().encode()),
                                  (WG_CONFIG, encoded(dict(public=public, month=month(), peers=[]))),
                                  (self.unit(), unit)]:
                target = os.path.join(self.folder(), path)
                self.store(target, content, True)
                created.append(target)
            self.wg_run('systemctl', 'daemon-reload')
        except Exception:
            for path in reversed(created):
                os.unlink(path)
            os.rmdir(self.folder())
            raise

    def running(self):
        return self.text([self.need('systemctl'), 'is-active', '--quiet', WG_UNIT])[0] == 0

    def counters(self):
        result = {}
        for line in self.wg_run('wg', 'show', WG_DEV, 'transfer').decode('ascii').splitlines():
            key, rx, tx = line.split()
            result[key] = (int(rx), int(tx))
        return result

    def uplinks6(self):
        routes = json.loads(self.wg_run('ip', '-j', '-6', 'route', 'show', 'default'))
        return sorted({r['dev'] for r in routes if r.get('dev') and r.get('type', 'unicast') == 'unicast'
                       and r['dev'] not in ('lo', WG_DEV) and not re.fullmatch('ns[a-f0-9]{12}', r['dev'])})

    def edit_peer(self, data, action):
        modify(data, action)
        if action['kind'] not in ('add', 'rotate'):
            return
        peer = next(p for p in data['peers'] if p['key'] == action['key'])
        if peer['full'] and '6' in peer.get('family', '4') and not self.uplinks6():
            fail(WG_ERROR, 'refused', 'No IPv6 default route')

    def routes(self, peers):
        internet = [p for p in peers if p['full'] and not blocked(p)]
        addresses = [p['ip'] for p in internet if '4' in p.get('family', '4')]
        rules = 'flush set inet nito_wg0 internet\n'
        if addresses:
            if not all(ipaddress.IPv4Address(ip) in ipaddress.ip_network('10.77.0.0/24') for ip in addresses):
                fail(WG_ERROR)
            rules += 'add element inet nito_wg0 internet { ' + ', '.join(addresses) + ' }\n'
            with open(self.path('proc/sys/net/ipv4/ip_forward'), 'r') as stream:
                forwarding = stream.read().strip()
            if forwarding != '1':
                with contextlib.suppress(FileExistsError):
                    fd = os.open(self.path(WG_FORWARD), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    try:
                        os.write(fd, b'0\n')
                    finally:
                        os.close(fd)
                with open(self.path('proc/sys/net/ipv4/ip_forward'), 'w') as stream:
                    stream.write('1\n')
        if getattr(self, 'ipv6', False):
            rules += 'flush set inet nito_wg0 internet6\nflush set inet nito_wg0 uplink6\n'
            clients = [peer6(p) for p in internet if '6' in p.get('family', '4')]
            if clients:
                devices = self.uplinks6()
                if devices:
                    conf = self.path('proc/sys/net/ipv6/conf')
                    before = self.forward6_state(conf)
                    vpn_forward6(conf, [WG_DEV] + devices)
                    self.remember_forward6(before, self.forward6_state(conf))
                    rules += 'add element inet nito_wg0 uplink6 { ' + ', '.join('"' + d + '"' for d in devices) + ' }\n'
                    rules += 'add element inet nito_wg0 internet6 { ' + ', '.join(clients) + ' }\n'
                self.uplinks = devices
            else:
                self.uplinks = None
        self.wg_run('nft', '-f', '-', data=rules.encode())

    def reconcile(self, data, live):
        allowed = {p['key']: p for p in data['peers'] if not blocked(p)}
        for key in live.keys() - allowed.keys():
            self.wg_run('wg', 'set', WG_DEV, 'peer', key, 'remove')
        self.ipv6 = data.get('ipv6') is True
        self.routes(data['peers'])
        for key in allowed.keys() - live.keys():
            peer = allowed[key]
            addresses = [peer['ip'] + '/32' if version == '4' else peer6(peer) + '/128'
                         for version in peer.get('family', '4')]
            self.wg_run('wg', 'set', WG_DEV, 'peer', key, 'allowed-ips', ','.join(addresses))

    def sample(self, action=None, first=False, final=False):
        with self.guard('data'):
            data = self.read()
            original = encoded(data)
            if self.wg_run('wg', 'show', WG_DEV, 'public-key').decode('ascii') != data['public']:
                fail(WG_ERROR)
            live = self.counters()
            if first:
                for p in data['peers']:
                    p.update(last_rx=0, last_tx=0)
            account(data, live, month())
            if action:
                self.edit_peer(data, action)
            if encoded(data) != original:
                self.save(data)
            expected = {p['key'] for p in data['peers'] if not blocked(p)}
            refresh = first or action or expected != set(live)
            if not final and not refresh and data.get('ipv6') and time.monotonic() >= getattr(self, 'check_uplink', 0):
                self.check_uplink = time.monotonic() + 30
                needs_route = any(p['key'] in expected and p['full'] and '6' in p.get('family', '4')
                                  for p in data['peers'])
                refresh = getattr(self, 'uplinks', None) != (self.uplinks6() if needs_route else None)
            if not final and refresh:
                self.check_uplink = time.monotonic() + 30
                self.reconcile(data, live)

    def clear_stale(self):
        code, output, _ = self.text([self.need('ip'), '-j', '-d', 'link', 'show', 'dev', WG_DEV])
        if code == 0:
            links = json.loads(output or '[]')
            if len(links) != 1 or links[0].get('ifname') != WG_DEV or links[0].get('linkinfo', {}).get('info_kind') != 'wireguard':
                fail(WG_ERROR, 'refused', WG_DEV)
            self.wg_run('ip', 'link', 'delete', 'dev', WG_DEV, 'type', 'wireguard')
        if self.text([self.need('nft'), 'list', 'table', 'inet', WG_TABLE])[0] == 0:
            self.wg_run('nft', 'delete', 'table', 'inet', WG_TABLE)

    def other_routers(self):
        try:
            if json.loads(self.read_text(self.path('run/nito-s2s-forward.json')) or '{}'):
                return True
            links = json.loads(self.wg_run('ip', '-j', '-d', 'link', 'show') or b'[]')
        except (Error, OSError, ValueError):
            return True
        for link in links:
            name = link.get('ifname', '')
            if name in ('lo', WG_DEV):
                continue
            if (link.get('linkinfo', {}).get('info_kind') in WG_ROUTERS
                    or re.match('(?:docker|virbr|lxcbr|lxdbr|incusbr|cni|podman|flannel|cali|kube|tun|tap)', name)):
                return True
        return False

    def forward6_state(self, conf):
        state = {}
        for name in sorted(os.listdir(conf)):
            if name in ('default', 'lo') or not re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', name):
                continue
            for key in (('forwarding',) if name == 'all' else ('accept_ra', 'force_forwarding')):
                value = self.read_text(os.path.join(conf, name, key)).strip()
                if value:
                    state[name + '/' + key] = value
        return state

    def remember_forward6(self, before, after):
        changed = {k: [v, after.get(k, '')] for k, v in before.items() if after.get(k, '') != v}
        if not changed:
            return
        path = self.path(WG_FORWARD6)
        saved = self.saved_forward6()
        changed.update(saved)
        self.store(path, encoded(changed), not saved and not os.path.lexists(path))

    def saved_forward6(self):
        path = self.path(WG_FORWARD6)
        if not os.path.lexists(path):
            return {}
        info = os.lstat(path)
        try:
            saved = json.loads(self.read_text(path)) if stat.S_ISREG(info.st_mode) and info.st_uid == self.owner else {}
        except ValueError:
            saved = {}
        return {k: v for k, v in saved.items()
                if re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}/(?:forwarding|accept_ra|force_forwarding)', k)
                and isinstance(v, list) and len(v) == 2 and all(re.fullmatch('-?[0-9]{1,3}', x or '') for x in v)} \
            if isinstance(saved, dict) else {}

    def restore_forwarding(self):
        others = []
        def routers():
            if not others:
                others.append(self.other_routers())
            return others[0]
        marker = self.path(WG_FORWARD)
        if os.path.lexists(marker):
            info = os.lstat(marker)
            if stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and self.read_text(marker).strip() == '0':
                path = self.path('proc/sys/net/ipv4/ip_forward')
                with open(path, 'r') as stream:
                    current = stream.read().strip()
                if current == '1' and not routers():
                    with open(path, 'w') as stream:
                        stream.write('0\n')
            os.unlink(marker)
        marker6 = self.path(WG_FORWARD6)
        if os.path.lexists(marker6):
            saved = self.saved_forward6()
            if saved and not routers():
                conf = self.path('proc/sys/net/ipv6/conf')
                for key in sorted(saved, key=lambda k: k != 'all/forwarding'):
                    previous, applied = saved[key]
                    path = os.path.join(conf, key)
                    if previous and os.path.isfile(path) and self.read_text(path).strip() == applied:
                        with open(path, 'w') as stream:
                            stream.write(previous + '\n')
            os.unlink(marker6)

    def read_text(self, path):
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as stream:
                return stream.read(65536)
        except FileNotFoundError:
            return ''

    def serve(self):
        stopping = []
        signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
        self.trusted_file(self.folder(), True)
        self.clear_stale()
        routes = self.wg_run('ip', '-j', '-4', 'route', 'show', 'table', 'all')
        for item in json.loads(routes):
            dst = item.get('dst', 'default')
            if dst != 'default' and ipaddress.ip_network(dst, strict=False).overlaps(ipaddress.ip_network('10.77.0.0/24')):
                fail(WG_ERROR)
        ipv6 = self.read().get('ipv6') is True
        if ipv6:
            self.check6()
        self.wg_run('ip', 'link', 'add', WG_DEV, 'type', 'wireguard')
        owned = False
        try:
            self.wg_run('wg', 'set', WG_DEV, 'listen-port', '51820', 'private-key', self.folder() + '/server.key')
            self.wg_run('ip', 'address', 'add', '10.77.0.1/24', 'dev', WG_DEV)
            if ipv6:
                self.wg_run('ip', '-6', 'address', 'add', WG6 + '1/64', 'dev', WG_DEV, 'nodad')
            rules = b'''create table inet nito_wg0
add set inet nito_wg0 internet { type ipv4_addr; }
add chain inet nito_wg0 input { type filter hook input priority -10; policy accept; }
add rule inet nito_wg0 input iifname "nito-wg0" ip daddr != 10.77.0.1 drop
add chain inet nito_wg0 forward { type filter hook forward priority -10; policy accept; }
add rule inet nito_wg0 forward iifname "nito-wg0" oifname "nito-wg0" accept
add rule inet nito_wg0 forward iifname "nito-wg0" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } drop
add rule inet nito_wg0 forward iifname "nito-wg0" ip saddr @internet accept
add rule inet nito_wg0 forward iifname "nito-wg0" drop
add chain inet nito_wg0 nat { type nat hook postrouting priority srcnat; policy accept; }
add rule inet nito_wg0 nat iifname "nito-wg0" oifname != "nito-wg0" ip saddr @internet masquerade
'''
            if ipv6:
                rules += b'''add set inet nito_wg0 internet6 { type ipv6_addr; }
add set inet nito_wg0 uplink6 { type ifname; }
add rule inet nito_wg0 input iifname "nito-wg0" ip6 daddr != fd77:6e69:746f::1 drop
insert rule inet nito_wg0 forward iifname "nito-wg0" oifname @uplink6 ip6 saddr @internet6 ip6 daddr 2000::/3 accept
add rule inet nito_wg0 forward oifname "nito-wg0" meta nfproto ipv6 ct state established,related accept
add rule inet nito_wg0 forward oifname "nito-wg0" meta nfproto ipv6 drop
add rule inet nito_wg0 nat iifname "nito-wg0" oifname @uplink6 ip6 saddr @internet6 masquerade
'''
            self.wg_run('nft', '-f', '-', data=rules)
            owned = True
            self.sample(first=True)
            self.wg_run('ip', 'link', 'set', WG_DEV, 'mtu', '1420', 'up')
            notify = os.environ.get('NOTIFY_SOCKET')
            if notify:
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                    sock.sendto(b'READY=1', '\x00' + notify[1:] if notify.startswith('@') else notify)
            while not stopping:
                time.sleep(3)
                self.sample()
            self.sample(final=True)
        finally:
            try:
                self.wg_run('ip', 'link', 'delete', 'dev', WG_DEV, 'type', 'wireguard')
                if owned:
                    self.wg_run('nft', 'delete', 'table', 'inet', WG_TABLE)
            finally:
                self.restore_forwarding()

    def wireguard_state(self, request):
        if not os.path.isdir(self.path('run/systemd/system')):
            fail('A required server program is unavailable.', 'unsupported', 'systemd')
        self.need('systemctl')
        ready = all(self.tool(t) for t in ('wg', 'ip', 'nft'))
        configured = os.path.lexists(self.folder())
        state = dict(ok=True, topic='wireguard', installed=ready, configured=configured, active=False, peers=[])
        watching = request.get('watchInstall') is True
        log_request = dict(request, op='inspect', logOffset=0, logId='') if watching and request.get('op') == 'apply' else request
        job = self.job(log_request) if watching or not ready or not configured else None
        if job and job['kind'] == 'package' and (job['running'] or watching):
            state['job'] = job
        if not ready and not (job or {}).get('running'):
            self.packages()
        if configured:
            self.trusted_file(self.unit())
            self.trusted_file(self.folder(), True)
            self.trusted_file(self.folder() + '/service.py')
            with self.guard('data'):
                data = self.read()
            active = self.running()
            state['ipv6'] = data.get('ipv6') is True
            state['dnsInstalled'] = bool(self.tool('dnsmasq'))
            state['dnsActive'] = (active and ready and state['dnsInstalled'] and self.dns_owned() and
                                  self.text([self.need('systemctl'), 'is-active', '--quiet', WG_DNS])[0] == 0)
            if request.get('dnsOnly') is True:
                state['active'] = active
                state['dnsInstallable'] = False
                if ready and active and not state['dnsInstalled']:
                    try:
                        self.packages(dns=True)
                        state['dnsInstallable'] = True
                    except Error:
                        pass
                return self.sealed(state, 'dns', ready, active, state['ipv6'], data['public'], state['dnsInstalled'],
                                   state['dnsActive'], state['dnsInstallable'])
            latest = self.handshakes() if ready and active and data['peers'] else {}
            if not active and data['month'] < month():
                account(data, {}, month())
            state.update(active=active, public=data['public'], month=data['month'])
            for peer in data['peers']:
                if '6' in peer.get('family', '4'):
                    peer = dict(peer, ip6=peer6(peer))
                state['peers'].append({**peer, 'blocked': blocked(peer), 'handshake': latest.get(peer['key'], 0)})
        identities = [(p['key'], p['ip'], p['name'], p['limit'], p['full'], p.get('family', '4')) for p in state['peers']]
        return self.sealed(state, ready, configured, state['active'], state.get('public'), identities, state.get('ipv6'),
                           state.get('dnsInstalled'), state.get('dnsActive'))

    def handle(self, request):
        if request.get('op') == 'inspect':
            return super().handle(request)
        if request.get('dnsOnly') is True:
            action = request.get('action')
            if not isinstance(action, dict) or action.get('kind') not in ('dnsinstall', 'dnson', 'dnsoff'):
                fail(WG_INVALID, 'refused')
        with self.guard('control'):
            return super().handle(request)

    def wireguard_apply(self, action, before):
        kind = action['kind']
        if before.get('job', {}).get('running'):
            fail('An update is already running on this server.', 'refused')
        if not before['installed'] or kind == 'dnsinstall':
            dns = kind == 'dnsinstall'
            if (dns and (not before['installed'] or not before['configured'] or before['dnsInstalled'])
                    or not dns and kind != 'install' or (self.job() or {}).get('running')):
                fail(WG_INVALID, 'refused')
            manager, args = self.packages(dns)
            holder = self.holder(manager)
            if self.manager_busy(manager) and not holder and not self.waits(manager, args[0]):
                fail('The package manager is busy on this server. Try again later.', 'refused')
            self.package_job(manager, 'package', args, holder)
        elif not before['configured']:
            if kind != 'setup':
                fail(WG_INVALID, 'refused')
            self.setup()
        elif kind == 'ipv6':
            self.enable6(before)
        elif kind in ('on', 'off'):
            if kind == 'on':
                self.update_service()
                self.wg_run('systemctl', 'start', WG_UNIT)
                self.wg_run('systemctl', 'enable', WG_UNIT)
            else:
                self.wg_run('systemctl', 'disable', '--now', WG_UNIT)
        elif kind in ('dnson', 'dnsoff'):
            if not before['active']:
                fail(WG_INVALID, 'refused')
            self.dns_switch(kind == 'dnson')
        elif kind not in ('add', 'rotate', 'remove', 'limit'):
            fail(WG_INVALID, 'refused')
        elif before['active']:
            self.sample(action)
        else:
            with self.guard('data'):
                data = self.read()
                account(data, {}, month())
                self.edit_peer(data, action)
                self.save(data)

System = WireSystem
if __name__ == '__main__':
    if sys.argv[1:] == ['--serve'] and os.geteuid() == 0:
        os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
        os.umask(0o077)
        WireSystem({}).serve()
    else:
        main()
