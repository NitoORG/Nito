TOPICS = ('services',)
PROTECTED_UNITS = ('ssh.service', 'sshd.service', 'dropbear.service', 'NetworkManager.service', 'systemd-networkd.service', 'networking.service',
                   'network.service', 'wicked.service', 'dhcpcd.service', 'dbus.service', 'dbus-broker.service', 'iwd.service',
                   'wpa_supplicant.service', 'connman.service', 'tailscaled.service', 'cloud-init-local.service')
PROTECTED_SERVICES = ('ssh', 'sshd', 'dropbear', 'NetworkManager', 'networking', 'network', 'netmount', 'wicked', 'dhcpcd', 'dbus', 'iwd',
                      'wpa_supplicant', 'connman', 'tailscale', 'tailscaled', 'udev', 'udevd', 'mdev', 'cloud-init-local')
SYSTEM_RUNLEVELS = ('sysinit', 'boot', 'shutdown')
SERVICE_NAME = re.compile(r'[A-Za-z0-9@_.:+-]{1,200}')

def protected_service(name, levels=()):
    return name in PROTECTED_SERVICES or name.startswith('net.') or any(level in SYSTEM_RUNLEVELS for level in levels)

class ServiceSystem(System):
    def services_state(self, request=None):
        init = self.init_system()
        if init == 'openrc':
            return self.openrc_state(request)
        if init == 'runit':
            return self.runit_state(request)
        if init != 'systemd':
            fail('This server does not use systemd, so its services cannot be managed here.')
        systemctl = self.tool('systemctl')
        code, listed = self.working([systemctl, 'list-units', '--type=service', '--all', '--no-legend', '--no-pager', '--plain'])
        code, files = self.working([systemctl, 'list-unit-files', '--type=service', '--no-legend', '--no-pager'])
        startup = {}
        for line in files.splitlines():
            cells = line.split()
            if len(cells) >= 2 and UNIT.fullmatch(cells[0]) and '@.' not in cells[0]:
                startup[cells[0]] = printable(cells[1], 30)
        units = {}
        for line in listed.splitlines():
            cells = line.split(None, 4)
            if len(cells) >= 4 and UNIT.fullmatch(cells[0]) and cells[1] != 'not-found':
                units[cells[0]] = {'active': printable(cells[2], 30), 'sub': printable(cells[3], 30),
                                   'description': printable(cells[4], 200) if len(cells) > 4 else ''}
        code, shown, error = self.text([systemctl, 'show', '--type=service', '--all', '-p', 'Id', '-p', 'CanReload', '--', '*'])
        reloads = {block.get('Id') for block in (dict(line.split('=', 1) for line in part.splitlines() if '=' in line)
                                                 for part in shown.split('\n\n')) if block.get('CanReload') == 'yes'} if code == 0 else set()
        services = []
        for name in sorted(set(units) | set(startup)):
            unit = units.get(name, {'active': 'inactive', 'sub': 'dead', 'description': ''})
            status = ('failed' if unit['active'] == 'failed' else 'exited' if unit['active'] == 'active' and unit['sub'] == 'exited'
                      else 'running' if unit['active'] in ('active', 'activating', 'reloading') else 'stopped')
            services.append({'name': name, 'status': status, 'sub': unit['sub'], 'startup': startup.get(name, ''),
                             'description': unit['description'], 'protected': name in PROTECTED_UNITS or name.startswith(('systemd-', 'ssh@', 'sshd@', 'dropbear@')),
                             'reload': status == 'running' and name in reloads})
        services.sort(key=lambda item: (item['status'] != 'failed', item['status'] not in ('running', 'exited'), item['name'].lower()))
        state = {'ok': True, 'topic': 'services', 'init': 'systemd', 'services': services[:MAX_ROWS]}
        wanted = (request or {}).get('detail')
        if isinstance(wanted, str) and (wanted in units or wanted in startup):
            lines = self.text([systemctl, 'status', '--no-pager', '--lines=0', '--', wanted])[1].splitlines()[:14]
            if self.tool('journalctl'):
                lines += [''] + self.text([self.tool('journalctl'), '--no-pager', '-q', '-o', 'short-iso', '-n', '15', '-u', wanted], 40)[1].splitlines()
            state['detail'] = {'name': wanted, 'text': '\n'.join(printable(line, 400) for line in lines)}
        if (request or {}).get('timers') is True:
            code, shown, error = self.text([systemctl, 'list-timers', '--all', '--no-pager', '--full'], 30)
            if code == 0:
                state['timers'] = '\n'.join(printable(line, 400) for line in shown.splitlines()[:MAX_ROWS + 10])
            else:
                state['timers_error'] = '\n'.join(printable(error or shown or 'exit %d' % code, 2000).splitlines()[:3])[:300]
        return self.sealed(state, 'services')

    def openrc_services(self):
        levels, states, services = {}, {}, []
        for path in glob.glob(self.path('etc/runlevels/*/*')):
            levels.setdefault(os.path.basename(path), []).append(os.path.basename(os.path.dirname(path)))
        for folder in ('inactive', 'stopping', 'starting', 'started', 'failed'):
            for path in glob.glob(self.path('run/openrc/%s/*' % folder)):
                states[os.path.basename(path)] = folder
        base = self.path('etc/init.d')
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if not SERVICE_NAME.fullmatch(name) or not os.path.isfile(path) or not os.access(path, os.X_OK):
                continue
            try:
                with open(path, 'rb') as handle:
                    head = handle.read(16384)
            except OSError:
                continue
            native = re.match(rb'#![ \t]*/(?:usr/)?s?bin/(?:openrc-run|runscript)\b', head)
            if not native and b'\n### BEGIN INIT INFO' not in head:
                continue
            described = re.search(rb'(?m)^[ \t]*description="([^"\n]{1,200})"' if native else rb'(?m)^# Short-Description:[ \t]*([^\n]{1,200})', head)
            reloads = bool(native and re.search(rb'(?m)^[ \t]*extra_(?:started_)?commands="[^"\n]*\breload\b', head) and re.search(rb'(?m)^[ \t]*reload\(\)', head))
            state = states.get(name, 'stopped')
            status = 'failed' if state == 'failed' else 'running' if state in ('started', 'starting') else 'stopped'
            services.append({'name': name, 'status': status, 'sub': state, 'startup': 'enabled' if levels.get(name) else 'disabled',
                             'levels': sorted(levels.get(name, [])), 'description': printable(described.group(1), 200) if described else '',
                             'protected': protected_service(name, levels.get(name, ())),
                             'reload': status == 'running' and reloads})
        return services

    def openrc_state(self, request):
        services = self.openrc_services()
        services.sort(key=lambda item: (item['status'] != 'failed', item['status'] != 'running', item['name'].lower()))
        state = {'ok': True, 'topic': 'services', 'init': 'openrc', 'services': services[:MAX_ROWS]}
        wanted = (request or {}).get('detail')
        if isinstance(wanted, str) and any(item['name'] == wanted for item in services):
            code, output, error = self.text([self.tool('rc-service'), wanted, 'status'])
            levels = next(item['levels'] for item in services if item['name'] == wanted)
            lines = (output + error).splitlines()[:14] + ['', 'Runlevels: ' + (' '.join(levels) or '-')]
            state['detail'] = {'name': wanted, 'text': '\n'.join(printable(line, 400) for line in lines)}
        return self.sealed(state, 'services')

    def runit_folder(self, name):
        link = self.path('var/service/' + name)
        return os.path.realpath(link) if os.path.lexists(link) else self.path('etc/sv/' + name)

    def runit_services(self):
        names = set()
        for base in (self.path('etc/sv'), self.path('var/service')):
            for name in os.listdir(base):
                if SERVICE_NAME.fullmatch(name) and os.path.isfile(os.path.join(base, name, 'run')):
                    names.add(name)
        services = []
        for name in sorted(names):
            linked = os.path.lexists(self.path('var/service/' + name))
            try:
                with open(self.path('var/service/%s/supervise/stat' % name), encoding='ascii', errors='replace') as handle:
                    state = handle.read(100).strip()
            except OSError:
                state = 'down' if linked else 'unlinked'
            word = state.split(',')[0].strip()
            status = 'running' if linked and word in ('run', 'finish') else 'stopped'
            startup = 'enabled' if linked and not os.path.lexists(os.path.join(self.runit_folder(name), 'down')) else 'disabled'
            services.append({'name': name, 'status': status, 'sub': printable(state, 30), 'startup': startup, 'description': '',
                             'protected': protected_service(name), 'reload': False, 'linked': linked})
        return services

    def runit_state(self, request):
        services = self.runit_services()
        services.sort(key=lambda item: (item['status'] != 'running', item['name'].lower()))
        state = {'ok': True, 'topic': 'services', 'init': 'runit', 'services': services[:MAX_ROWS]}
        wanted = (request or {}).get('detail')
        if isinstance(wanted, str) and any(item['name'] == wanted for item in services):
            code, output, error = self.text([self.tool('sv'), 'status', self.path('var/service/' + wanted)])
            lines = (output + error).splitlines()[:14]
            state['detail'] = {'name': wanted, 'text': '\n'.join(printable(line, 400) for line in lines)}
        return self.sealed(state, 'services')

    def runit_down(self, name, present):
        path = os.path.join(self.runit_folder(name), 'down')
        if present and not os.path.lexists(path):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644))
        elif not present and os.path.lexists(path):
            os.unlink(path)

    def services_apply(self, action, before):
        operation, name = action['kind'], action.get('name')
        known = {item['name']: item for item in before['services']}
        if operation not in ('start', 'stop', 'restart', 'reload', 'enable', 'disable') or not isinstance(name, str) or name not in known:
            fail('The server management request is invalid.')
        if operation == 'reload' and not known[name]['reload']:
            fail('This service cannot reload its configuration.', 'blocked')
        if known[name]['protected'] and (operation in ('stop', 'disable') or name not in ('ssh.service', 'sshd.service', 'ssh', 'sshd')):
            fail('This service is needed for this connection and cannot be stopped or disabled.', 'blocked')
        init = before.get('init', 'systemd')
        if init == 'openrc':
            rc_update = self.need('rc-update')
            if operation == 'enable':
                self.changed([rc_update, 'add', name, 'default'], 30)
            elif operation == 'disable':
                self.changed([rc_update, 'del', name] + known[name]['levels'], 30)
            else:
                self.changed([self.need('rc-service'), name, operation], 70)
        elif init == 'runit':
            sv, folder = self.need('sv'), self.path('var/service/' + name)
            if not os.path.isdir(self.path('etc/sv/' + name)) and not known[name]['linked']:
                fail('The server management request is invalid.')
            if operation == 'enable':
                self.runit_down(name, False)
                if not known[name]['linked']:
                    self.runit_link(name)
            elif operation == 'disable':
                self.runit_down(name, True)
            elif operation == 'start':
                if not known[name]['linked']:
                    self.runit_down(name, True)
                    self.runit_link(name)
                self.changed([sv, '-w', '30', 'up', folder], 70)
            else:
                self.changed([sv, '-w', '30', {'stop': 'down'}.get(operation, operation), folder], 70)
        else:
            self.changed([self.tool('systemctl'), operation, '--', name], 70)

System = ServiceSystem
if __name__ == '__main__':
    main()
