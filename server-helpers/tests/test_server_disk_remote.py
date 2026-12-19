import importlib.util
import os
import pathlib
import re
import sys
import tempfile
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('server_disk_remote', ROOT / 'src/server_disk_remote.py')
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)

GIB = 1024 ** 3
TOOLS = ('lsblk', 'mount', 'umount', 'growpart', 'resize2fs', 'xfs_growfs', 'btrfs', 'pvresize', 'lvextend', 'lvs', 'e2fsck', 'xfs_repair',
         'smartctl', 'mkfs.ext4', 'mkfs.xfs', 'mkfs.btrfs', 'wipefs', 'udevadm', 'systemctl')

def disk(name, size, **more):
    return dict({'name': name, 'title': name, 'parent': '', 'type': 'disk', 'size': size * GIB, 'fs': '', 'label': '', 'uuid': '',
                 'ro': 0, 'rm': 0, 'rota': 0, 'model': 'Fixture disk', 'serial': 'S-' + name, 'tran': 'sata'}, **more)

def part(name, parent, start, size, fs='', uuid='', **more):
    return dict(disk(name, size, model='', serial='', tran=''), parent=parent, type='part', fs=fs, uuid=uuid, start=start * GIB // 512, **more)

class Server:
    def __init__(self, folder, tools=TOOLS, home='/home/admin1'):
        self.root = pathlib.Path(folder)
        self.filled = {}
        self.calls, self.refuse, self.busy, self.health = [], set(), set(), 'SMART overall-health self-assessment test result: PASSED\n'
        self.devices = [
            disk('sda', 40), part('sda1', 'sda', 0, 1, 'vfat', 'AAAA-0001'), part('sda2', 'sda', 1, 29, 'ext4', '11111111-aaaa'),
            disk('sdb', 100), part('sdb1', 'sdb', 0, 60, 'ext4', '22222222-bbbb', label='data'), part('sdb2', 'sdb', 60, 40, 'xfs', '33333333-cccc'),
            disk('sdc', 50),
            disk('sdd', 80), part('sdd1', 'sdd', 0, 80, 'LVM2_member', 'pv-uuid-0001'),
            dict(disk('dm-0', 40, model='', serial='', tran=''), title='vg-app', parent='sdd1', type='lvm', fs='ext4', uuid='44444444-dddd'),
            disk('sde', 8), part('sde1', 'sde', 0, 8, 'swap', '55555555-eeee'),
            disk('sdf', 20), part('sdf1', 'sdf', 0, 20, 'ext4', '66666666-ffff'),
            dict(disk('loop0', 1), type='loop'), dict(disk('sr0', 1), type='rom'), disk('zram0', 2),
        ]
        self.mounted = [('sda2', '/', 'ext4'), ('sda1', '/boot/efi', 'vfat'), ('sdb1', '/data', 'ext4'), ('dm-0', '/srv/app', 'ext4'),
                        ('sdf1', '/home', 'ext4')]
        self.swaps = ['sde1']
        self.volume_free = 40 * GIB
        for name in ('dev/mapper', 'proc/self', 'etc', 'bin', 'run/systemd/system', 'data', 'srv/app', 'home', 'mnt', 'boot/efi'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        for tool in tools:
            (self.root / 'bin' / tool).write_text('')
        self.fstab('UUID=11111111-aaaa / ext4 defaults 0 1\nUUID=AAAA-0001 /boot/efi vfat umask=0077 0 1\n'
                   '# data disk\nUUID=22222222-bbbb /data ext4 defaults,nofail 0 2\n/dev/sde1 none swap sw 0 0\n')
        self.publish()
        self.disks = self.new(home)

    def new(self, home='/home/admin1'):
        return REMOTE.Disks({'uid': 1000, 'user': 'admin1', 'home': home}, root=str(self.root), programs=(str(self.root / 'bin'),),
                            run=self.run, trusted=lambda path: path, space=self.space, owner=os.getuid(), unused=lambda path: path not in self.busy)

    def fstab(self, text, mode=0o644):
        path = self.root / 'etc/fstab'
        path.write_text(text)
        path.chmod(mode)

    def device(self, name):
        return next(item for item in self.devices if item['name'] == name)

    def publish(self):
        for index, item in enumerate(self.devices):
            name = item['name']
            (self.root / 'dev' / name).write_text('')
            block = self.root / 'sys/class/block' / name
            (block / 'holders').mkdir(parents=True, exist_ok=True)
            (block / 'dev').write_text('8:%d\n' % index)
            (block / 'size').write_text('%d\n' % (item['size'] // 512))
            if item['type'] == 'disk':
                (block / 'diskseq').write_text('%d\n' % item.get('seq', index + 1))
            if item['type'] == 'part':
                (block / 'start').write_text('%d\n' % (item['start'] or 2048))
                (block / 'partition').write_text(re.sub(r'.*?(\d+)$', r'\1', name) + '\n')
        link = self.root / 'dev/mapper/vg-app'
        if not link.is_symlink():
            link.symlink_to('../dm-0')
        lines = ['%d 1 8:%d / %s rw,relatime shared:1 - %s %s rw' % (20 + index, [d['name'] for d in self.devices].index(name), point.replace(' ', '\\040'),
                 system, '/dev/mapper/vg-app' if name == 'dm-0' else '/dev/' + name) for index, (name, point, system) in enumerate(self.mounted)]
        lines.append('90 1 0:21 / /proc rw - proc proc rw')
        (self.root / 'proc/self/mountinfo').write_text('\n'.join(lines) + '\n')
        (self.root / 'proc/swaps').write_text('Filename Type Size Used Priority\n' + ''.join('/dev/%s partition 1 0 -2\n' % name for name in self.swaps))

    def space(self, path):
        point = '/' + os.path.relpath(path, self.root).replace('.', '', 1).lstrip('/')
        size = next(self.device(name)['size'] for name, where, system in self.mounted if where == point)
        blocks = int(self.filled.get(point, 0.98) * size) // 4096
        return SimpleNamespace(f_blocks=blocks, f_frsize=4096, f_bfree=blocks * 4 // 10, f_bavail=blocks * 35 // 100,
                               f_files=0 if point == '/home' else 1000, f_favail=250)

    def run(self, arguments, data=None, timeout=20):
        tool, rest = os.path.basename(arguments[0]), list(arguments[1:])
        self.calls.append([tool] + rest)
        if tool in self.refuse:
            return 1, b'', (tool + ': refused by fixture').encode()
        if tool == 'lsblk':
            rows = []
            for item in self.devices:
                rows.append('KNAME="%s" NAME="%s" PKNAME="%s" TYPE="%s" SIZE="%d" FSTYPE="%s" LABEL="%s" UUID="%s" RO="%d" RM="%d" ROTA="%d" MODEL="%s" SERIAL="%s" TRAN="%s"'
                            % (item['name'], item['title'], item['parent'], item['type'], item['size'], item['fs'], item['label'].replace(' ', '\\x20'),
                               item['uuid'], item['ro'], item['rm'], item['rota'], item['model'].replace(' ', '\\x20'), item['serial'], item['tran']))
            return 0, '\n'.join(rows).encode(), b''
        if tool == 'mount':
            name = os.path.basename(rest[0])
            self.mounted.append((name, rest[1], self.device(name)['fs']))
        elif tool == 'umount':
            self.mounted = [entry for entry in self.mounted if entry[1] != rest[0]]
        elif tool.startswith('mkfs.'):
            item = self.device(os.path.basename(rest[-1]))
            item['fs'], item['uuid'] = tool[5:], 'new-uuid-0001'
            item['label'] = rest[rest.index('-L') + 1] if '-L' in rest else ''
        elif tool == 'growpart' and '--dry-run' not in rest:
            item = self.device(os.path.basename(rest[0]) + rest[1])
            item['size'] = self.device(item['parent'])['size'] - item['start'] * 512 - 34 * 512
        elif tool == 'lvextend':
            grown = int(rest[rest.index('-L') + 1].strip('+b'))
            self.device('dm-0')['size'] += grown
            self.volume_free -= grown
        elif tool == 'lvs':
            return 0, ('  /dev/mapper/vg-app|%d\n' % self.volume_free).encode(), b''
        elif tool == 'smartctl':
            return (8 if 'FAILED' in self.health else 0), self.health.encode(), b''
        elif tool == 'e2fsck':
            return 4, b'Inode 12 has an invalid extent\n', b''
        self.publish()
        return 0, b'', b''

    def state(self):
        state = self.new().state()
        return state, {item['name']: item for item in state['devices']}

    def apply(self, action, snapshot=None):
        return self.new().apply({'op': 'apply', 'snapshot': snapshot or self.state()[0]['snapshot'], 'action': action})

    def refused(self, test, action, code, snapshot=None):
        with test.assertRaises(REMOTE.Error) as raised:
            self.apply(action, snapshot)
        test.assertEqual(raised.exception.code, code, str(raised.exception))
        return raised.exception

    def table(self):
        return (self.root / 'etc/fstab').read_text()

class DiskRemoteTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.server = Server(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def test_lists_disks_with_space_and_only_the_actions_that_can_work(self):
        state, devices = self.server.state()
        self.assertEqual([item['name'] for item in state['devices']],
                         ['sda', 'sda1', 'sda2', 'sdb', 'sdb1', 'sdb2', 'sdc', 'sdd', 'sdd1', 'dm-0', 'sde', 'sde1', 'sdf', 'sdf1'])
        self.assertEqual(state['systems'], ['ext4', 'xfs', 'btrfs'])
        self.assertEqual(state['missing'], [])
        self.assertEqual((devices['sdb1']['parent'], devices['sdb1']['mounts'], devices['sdb1']['label'], devices['sdb1']['startup']), ('sdb', ['/data'], 'data', True))
        blocks = int(0.98 * 60 * GIB) // 4096
        self.assertEqual((devices['sdb1']['total'], devices['sdb1']['used'], devices['sdb1']['free']),
                         (blocks * 4096, (blocks - blocks * 4 // 10) * 4096, (blocks * 35 // 100) * 4096))
        self.assertEqual((devices['sdb2']['total'], devices['sdb2']['mounts'], devices['sdb2']['startup']), (-1, [], False))
        self.assertEqual(devices['sda']['model'], 'Fixture disk')
        self.assertEqual(devices['dm-0']['mounts'], ['/srv/app'])
        self.assertTrue(devices['sde1']['swap'])
        self.assertTrue(all(devices[name]['system'] for name in ('sda', 'sda1', 'sda2', 'sdf', 'sdf1')))
        self.assertFalse(any(devices[name]['system'] for name in ('sdb', 'sdb1', 'sdb2', 'sdc', 'sdd', 'dm-0', 'sde1')))
        self.assertEqual(devices['sda1']['actions'], [])
        self.assertEqual(devices['sda2']['actions'], ['grow'])
        self.assertEqual(devices['sdf1']['actions'], [])
        self.assertEqual(devices['sde1']['actions'], [])
        self.assertEqual(devices['sdb1']['actions'], ['unmount', 'startup'])
        self.assertEqual(devices['sdb2']['actions'], ['mount', 'format', 'check'])
        self.assertEqual(devices['sdc']['actions'], ['format', 'check'])
        self.assertEqual(devices['sdd']['actions'], ['check'])
        self.assertEqual(devices['sdd1']['actions'], [])
        self.assertEqual(devices['dm-0']['actions'], ['unmount', 'startup', 'grow'])
        self.assertEqual((devices['sda2']['grow'], devices['dm-0']['grow']), (10 * GIB - 34 * 512, 40 * GIB))
        self.assertEqual((devices['sda']['unallocated'], devices['sdb']['unallocated'], devices['sdc']['unallocated']), (10 * GIB, 0, 0))
        self.assertNotIn('children', devices['sda'])
        self.server.filled['/data'] = 0.95
        changed, later = self.server.state()
        self.assertNotEqual(later['sdb1']['total'], devices['sdb1']['total'])
        self.assertEqual(changed['snapshot'], state['snapshot'])

    def test_pi_firmware_and_root_alias(self):
        server = self.server
        server.devices += [disk('mmcblk0', 32), part('mmcblk0p1', 'mmcblk0', 0, 1, 'vfat', 'ABCD-1234'),
                           part('mmcblk0p2', 'mmcblk0', 1, 31, 'ext4', 'AAAA-2222')]
        server.mounted = [('mmcblk0p2', '/', 'ext4'), ('mmcblk0p1', '/boot/firmware', 'vfat')]
        server.fstab('PARTUUID=fa1122aa-01 /boot/firmware vfat defaults 0 2\n')
        server.publish()
        link = server.root / 'dev/disk/by-partuuid/fa1122aa-01'
        link.parent.mkdir(parents=True)
        link.symlink_to('../../mmcblk0p1')
        info = server.root / 'proc/self/mountinfo'
        info.write_text(info.read_text().replace('/dev/mmcblk0p2', '/dev/root'))
        devices = server.state()[1]
        self.assertTrue(all(devices[name]['system'] for name in ('mmcblk0', 'mmcblk0p1', 'mmcblk0p2')))
        self.assertEqual(devices['mmcblk0p2']['mounts'], ['/'])
        self.assertNotIn('partuuid', devices['mmcblk0p1'])
        for action in ('startup', 'unmount'):
            server.refused(self, {'kind': action, 'device': 'mmcblk0p1', 'enable': False}, 'blocked')
        server.mounted.pop()
        server.publish()
        server.refused(self, {'kind': 'format', 'device': 'mmcblk0p1', 'system': 'ext4'}, 'blocked')
        self.assertIn('format', server.state()[1]['sdb2']['actions'])

    def test_firmware_without_udev_and_legacy_lsblk(self):
        server = self.server
        server.mounted = [item for item in server.mounted if item[0] != 'sda1']
        server.publish()
        server.fstab('PARTUUID=AB123456-01 /boot/firmware/ vfat defaults 0 2\n')
        run = server.run
        def query(args, data, timeout):
            if args[-1].endswith(',PARTUUID'):
                code, rows, error = run(args, data, timeout)
                return code, rows.replace(b'KNAME="sda1"', b'KNAME="sda1" PARTUUID="ab123456-01"'), error
            return run(args, data, timeout)
        server.run = query
        self.assertTrue(server.state()[1]['sda1']['system'])
        server.refused(self, {'kind': 'format', 'device': 'sda1', 'system': 'ext4'}, 'blocked')
        server.run = lambda args, data, timeout: (1, b'', b'unknown column') if args[-1].endswith(',PARTUUID') else run(args, data, timeout)
        server.fstab('UUID=AAAA-0001 /boot/firmware vfat defaults 0 2\n')
        self.assertTrue(server.state()[1]['sda1']['system'])
        self.assertIn('format', server.state()[1]['sdb2']['actions'])

    def test_ambiguous_boot_partition(self):
        server = Server(tempfile.mkdtemp(dir=self.folder.name), tools=TOOLS + ('blkid',))
        server.mounted = [item for item in server.mounted if item[0] != 'sda1']
        server.publish()
        server.fstab('PARTUUID=fa1122aa-01 /boot/firmware vfat defaults 0 2\n')
        rows = [b'/dev/sda1: PARTUUID="fa1122aa-01"']
        run = server.run
        server.run = lambda args, data=None, timeout=20: ((0, b'\n'.join(rows), b'') if os.path.basename(args[0]) == 'blkid'
                                                          else run(args, data, timeout))
        self.assertTrue(server.state()[1]['sda1']['system'])
        self.assertIn('format', server.state()[1]['sdb2']['actions'])
        rows.append(b'/dev/sdb2: PARTUUID="fa1122aa-01"')
        for name in ('sda1', 'sdb2'):
            server.refused(self, {'kind': 'format', 'device': name, 'system': 'ext4'}, 'blocked')

    def test_missing_programs_remove_their_actions(self):
        server = Server(tempfile.mkdtemp(dir=self.folder.name), tools=('lsblk', 'mount', 'umount', 'mkfs.ext4'))
        state, devices = server.state()
        self.assertEqual(state['systems'], ['ext4'])
        self.assertIn('growpart', state['missing'])
        self.assertEqual(devices['sda2']['actions'], [])
        self.assertEqual(devices['dm-0']['actions'], ['unmount', 'startup'])
        self.assertEqual(devices['sdb2']['actions'], ['mount', 'format'])
        self.assertEqual(devices['sdc']['actions'], ['format'])
        server.refused(self, {'kind': 'check', 'device': 'sdc'}, 'blocked')
        server.refused(self, {'kind': 'format', 'device': 'sdc', 'system': 'xfs'}, 'invalid')
        bare = Server(tempfile.mkdtemp(dir=self.folder.name), tools=())
        with self.assertRaises(REMOTE.Error) as raised:
            bare.new().state()
        self.assertEqual((raised.exception.code, raised.exception.detail), ('unsupported', 'lsblk'))

    def test_mount_uses_an_empty_folder_and_can_add_startup(self):
        server = self.server
        for point in ('/', '/etc', '/usr', '/var', '/home', '/proc/x', '/run/x', '/dev/x', '/sys/x', 'mnt/x', '/mnt/../etc', '/mnt/a b', '/mnt/.x',
                      '/data', '/mnt/x/', '//mnt', ''):
            server.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': point}, 'invalid')
        (server.root / 'mnt/full').mkdir()
        (server.root / 'mnt/full/file').write_text('x')
        server.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/full'}, 'invalid')
        (server.root / 'mnt/link').symlink_to('full')
        server.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/link/x'}, 'invalid')
        self.assertFalse(any(call[0] == 'mount' for call in server.calls))
        before = server.table()
        state = server.apply({'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/new/store', 'startup': True})
        devices = {item['name']: item for item in state['devices']}
        self.assertIn(['mount', '/dev/sdb2', '/mnt/new/store'], server.calls)
        self.assertEqual(os.stat(server.root / 'mnt/new').st_mode & 0o777, 0o755)
        self.assertEqual((devices['sdb2']['mounts'], devices['sdb2']['startup'], devices['sdb2']['actions']), (['/mnt/new/store'], True, ['unmount', 'startup']))
        self.assertEqual(server.table(), before + 'UUID=33333333-cccc /mnt/new/store xfs defaults,nofail 0 0\n')
        self.assertEqual((server.root / 'etc/fstab.nito').read_text(), before)
        self.assertIn(['systemctl', 'daemon-reload'], server.calls)
        for name in ('sdb1', 'sda2', 'sde1', 'sdc', 'sdd1', 'sdb'):
            server.refused(self, {'kind': 'mount', 'device': name, 'point': '/mnt/other'}, 'blocked')

    def test_unmount_never_touches_the_system_and_keeps_other_startup_lines(self):
        server = self.server
        for name in ('sda2', 'sda1', 'sdf1', 'sda', 'sde1'):
            server.refused(self, {'kind': 'unmount', 'device': name}, 'blocked')
        self.assertFalse(any(call[0] == 'umount' for call in server.calls))
        before = server.table()
        state = server.apply({'kind': 'unmount', 'device': 'sdb1'})
        self.assertIn(['umount', '/data'], server.calls)
        self.assertEqual(server.table(), before)
        devices = {item['name']: item for item in state['devices']}
        self.assertEqual((devices['sdb1']['mounts'], devices['sdb1']['startup']), ([], True))
        self.assertEqual(devices['sdb1']['actions'], ['mount', 'format', 'startup', 'check'])
        server.apply({'kind': 'startup', 'device': 'sdb1', 'enable': False})
        self.assertEqual(server.table(), before.replace('UUID=22222222-bbbb /data ext4 defaults,nofail 0 2\n', ''))
        self.assertIn('# data disk\n', server.table())
        server.refuse.add('umount')
        error = server.refused(self, {'kind': 'unmount', 'device': 'dm-0', 'startup': False}, 'refused')
        self.assertIn('refused by fixture', error.detail)

    def test_startup_lines_of_the_system_are_never_removed(self):
        server = self.server
        server.refused(self, {'kind': 'startup', 'device': 'sda2', 'enable': False}, 'blocked')
        before = server.table()
        server.apply({'kind': 'startup', 'device': 'dm-0', 'enable': True})
        self.assertEqual(server.table(), before + 'UUID=44444444-dddd /srv/app ext4 defaults,nofail 0 2\n')
        server.apply({'kind': 'startup', 'device': 'dm-0', 'enable': True})
        self.assertEqual(server.table().count('/srv/app'), 1)
        server.apply({'kind': 'startup', 'device': 'dm-0', 'enable': False})
        self.assertEqual(server.table(), before)
        server.fstab(before, 0o666)
        self.assertNotIn('startup', server.state()[1]['dm-0']['actions'])
        server.refused(self, {'kind': 'startup', 'device': 'dm-0', 'enable': True}, 'blocked')

    def test_startup_keeps_the_limits_of_the_mount_and_never_doubles_a_folder(self):
        server = self.server
        info = server.root / 'proc/self/mountinfo'
        info.write_text(info.read_text().replace('/srv/app rw,relatime', '/srv/app ro,nosuid,nodev,noexec,relatime'))
        before = server.table()
        server.apply({'kind': 'startup', 'device': 'dm-0', 'enable': True})
        self.assertEqual(server.table(), before + 'UUID=44444444-dddd /srv/app ext4 defaults,nofail,ro,nosuid,nodev,noexec 0 2\n')
        server.apply({'kind': 'startup', 'device': 'dm-0', 'enable': False})
        info.write_text(info.read_text().replace(' / /srv/app ', ' /inner /srv/app '))
        server.refused(self, {'kind': 'startup', 'device': 'dm-0', 'enable': True}, 'blocked')
        self.assertEqual(server.table(), before)
        server.fstab(before + 'UUID=99999999-absent /mnt/backup ext4 defaults,nofail 0 2\n')
        (server.root / 'mnt/backup').mkdir()
        server.apply({'kind': 'unmount', 'device': 'sdb1'})
        server.refused(self, {'kind': 'mount', 'device': 'sdb1', 'point': '/mnt/backup', 'startup': True}, 'invalid')
        self.assertFalse(any(call[0] == 'mount' for call in server.calls))

    def test_format_only_free_devices_outside_the_system(self):
        server = self.server
        for name in ('sda', 'sda1', 'sda2', 'sdb', 'sdb1', 'sdd', 'sdd1', 'dm-0', 'sde1', 'sdf1'):
            server.refused(self, {'kind': 'format', 'device': name, 'system': 'ext4'}, 'blocked')
        for action in ({'system': 'vfat'}, {'system': 'ext4', 'label': 'has space'}, {'system': 'ext4', 'label': 'x' * 13}, {'system': 'ext4', 'label': 5}, {}):
            server.refused(self, dict({'kind': 'format', 'device': 'sdc'}, **action), 'invalid')
        server.busy.add('/dev/sdc')
        server.refused(self, {'kind': 'format', 'device': 'sdc', 'system': 'ext4'}, 'blocked')
        server.busy.clear()
        self.assertFalse(any(call[0].startswith('mkfs') or call[0] == 'wipefs' for call in server.calls))
        state = server.apply({'kind': 'format', 'device': 'sdc', 'system': 'ext4', 'label': 'backup-1'})
        self.assertIn(['wipefs', '-a', '/dev/sdc'], server.calls)
        self.assertIn(['mkfs.ext4', '-F', '-q', '-E', 'nodiscard', '-L', 'backup-1', '/dev/sdc'], server.calls)
        devices = {item['name']: item for item in state['devices']}
        self.assertEqual((devices['sdc']['fs'], devices['sdc']['label'], devices['sdc']['actions']), ('ext4', 'backup-1', ['mount', 'format', 'check']))
        server.apply({'kind': 'unmount', 'device': 'sdb1'})
        server.apply({'kind': 'format', 'device': 'sdb1', 'system': 'xfs'})
        self.assertIn(['mkfs.xfs', '-f', '-q', '-K', '/dev/sdb1'], server.calls)
        self.assertNotIn('/data', server.table())
        self.assertIn('UUID=11111111-aaaa / ext4', server.table())

    def test_grow_takes_the_space_behind_a_partition_or_in_the_volume_group(self):
        server = self.server
        server.apply({'kind': 'grow', 'device': 'sda2', 'amount': 10 * GIB - 34 * 512})
        self.assertEqual([call for call in server.calls if call[0] in ('growpart', 'resize2fs')],
                         [['growpart', '--dry-run', '/dev/sda', '2'], ['growpart', '/dev/sda', '2'], ['resize2fs', '/dev/sda2']])
        self.assertEqual(server.state()[1]['sda2']['actions'], [])
        server.calls.clear()
        server.apply({'kind': 'grow', 'device': 'dm-0', 'amount': 40 * GIB})
        self.assertEqual([call for call in server.calls if call[0] in ('lvextend', 'resize2fs')],
                         [['lvextend', '-L', '+%db' % (40 * GIB), '/dev/mapper/vg-app'], ['resize2fs', '/dev/dm-0']])
        server.refused(self, {'kind': 'grow', 'device': 'dm-0', 'amount': 40 * GIB}, 'blocked')
        server.refused(self, {'kind': 'grow', 'device': 'sdb1', 'amount': 1}, 'blocked')
        server.filled['/data'] = 0.5
        self.assertEqual(server.state()[1]['sdb1']['actions'], ['unmount', 'startup', 'grow'])
        server.calls.clear()
        server.apply({'kind': 'grow', 'device': 'sdb1', 'amount': server.state()[1]['sdb1']['grow']})
        self.assertEqual([call for call in server.calls if call[0] != 'lsblk' and call[0] != 'lvs'], [['resize2fs', '/dev/sdb1']])
        other = Server(tempfile.mkdtemp(dir=self.folder.name))
        other.refuse.add('growpart')
        other.refused(self, {'kind': 'grow', 'device': 'sda2', 'amount': 10 * GIB - 34 * 512}, 'refused')
        self.assertEqual([call for call in other.calls if call[0] in ('growpart', 'resize2fs')], [['growpart', '--dry-run', '/dev/sda', '2']])

    def test_a_disk_held_by_another_device_is_not_free(self):
        server = self.server
        self.assertIn('format', server.state()[1]['sdc']['actions'])
        (server.root / 'sys/class/block/sdc/holders/dm-0').mkdir()
        self.assertEqual(server.state()[1]['sdc']['actions'], ['check'])
        server.refused(self, {'kind': 'format', 'device': 'sdc', 'system': 'ext4'}, 'blocked')
        server.mounted.append(('sdb2', '/mnt/my disk', 'xfs'))
        server.publish()
        info = server.root / 'proc/self/mountinfo'
        info.write_text(info.read_text().replace('/dev/sdb2', 'unnamed'))
        self.assertEqual(server.state()[1]['sdb2']['mounts'], ['/mnt/my disk'])
        self.assertNotIn('format', server.state()[1]['sdb2']['actions'])
        self.assertIn('startup', server.state()[1]['sdb2']['actions'])
        before = server.table()
        server.apply({'kind': 'startup', 'device': 'sdb2', 'enable': True})
        self.assertIn(' /mnt/my\\040disk xfs defaults,nofail 0 0\n', server.table())
        self.assertTrue(server.state()[1]['sdb2']['startup'])
        server.apply({'kind': 'startup', 'device': 'sdb2', 'enable': False})
        self.assertEqual(server.table(), before)
        self.assertEqual(REMOTE.fstab_field('/mnt/a b\\c\td'), '/mnt/a\\040b\\134c\\011d')

    def test_without_udev_the_file_systems_come_from_blkid(self):
        server = Server(tempfile.mkdtemp(dir=self.folder.name), tools=TOOLS + ('blkid',))
        for item in server.devices:
            item['known'] = (item['fs'], item['uuid'], item['label'])
            item['fs'] = item['uuid'] = item['label'] = ''
        answer = ''.join('/dev/%s: LABEL="%s" UUID="%s" TYPE="%s"\n' % (item['name'], item['known'][2], item['known'][1], item['known'][0])
                         for item in server.devices if item['known'][0])
        run = server.run
        server.run = lambda arguments, data=None, timeout=20: ((0, answer.encode(), b'') if os.path.basename(arguments[0]) == 'blkid'
                                                               else run(arguments, data, timeout))
        devices = server.state()[1]
        self.assertEqual((devices['sdb2']['fs'], devices['sdb2']['uuid'], devices['sdb1']['label']), ('xfs', '33333333-cccc', 'data'))
        self.assertEqual(devices['sdb2']['actions'], ['mount', 'format', 'check'])
        self.assertEqual(devices['sdd1']['actions'], [])
        (server.root / 'run/udev/data').mkdir(parents=True)
        self.assertEqual(server.state()[1]['sdb2']['fs'], '')

    def test_a_replaced_disk_is_not_the_confirmed_disk(self):
        server = self.server
        for change in (lambda: server.device('sdc').update(serial='OTHER-PHYSICAL-DISK'), lambda: server.device('sdc').update(model='Other model'),
                       lambda: (server.root / 'sys/class/block/sdc/diskseq').write_text('99\n'),
                       lambda: (server.root / 'sys/class/block/sdc/wwid').write_text('naa.5000c500a1b2c3d4\n')):
            old = server.state()[0]['snapshot']
            change()
            server.refused(self, {'kind': 'format', 'device': 'sdc', 'system': 'ext4'}, 'changed', old)
        self.assertFalse(any(call[0].startswith('mkfs') or call[0] == 'wipefs' for call in server.calls))
        snapshot, swapped, asked = server.state()[0]['snapshot'], server.new(), []
        real = swapped.kernel_identity
        swapped.kernel_identity = lambda name, parent: (['8:6', 0, 1, 12345, ''] if name == 'sdc' and asked.append(1) is None and len(asked) > 1
                                                        else real(name, parent))
        with self.assertRaises(REMOTE.Error) as raised:
            swapped.apply({'op': 'apply', 'snapshot': snapshot, 'action': {'kind': 'format', 'device': 'sdc', 'system': 'ext4'}})
        self.assertEqual((raised.exception.code, len(asked)), ('changed', 2))
        self.assertFalse(any(call[0].startswith('mkfs') or call[0] == 'wipefs' for call in server.calls))
        import shutil
        shutil.rmtree(server.root / 'sys/class/block/sdb2')
        self.assertEqual(server.new().state()['devices'][5]['actions'], [])

    def test_grow_is_the_amount_that_was_confirmed(self):
        server = self.server
        old = server.state()[0]['snapshot']
        self.assertEqual(server.state()[1]['dm-0']['grow'], 40 * GIB)
        server.volume_free = 60 * GIB
        server.refused(self, {'kind': 'grow', 'device': 'dm-0', 'amount': 40 * GIB}, 'changed', old)
        server.refused(self, {'kind': 'grow', 'device': 'dm-0', 'amount': 40 * GIB}, 'changed')
        server.refused(self, {'kind': 'grow', 'device': 'dm-0'}, 'changed')
        self.assertFalse(any(call[0] == 'lvextend' for call in server.calls))
        server.apply({'kind': 'grow', 'device': 'dm-0', 'amount': 60 * GIB})
        self.assertIn(['lvextend', '-L', '+%db' % (60 * GIB), '/dev/mapper/vg-app'], server.calls)

    def test_a_line_another_program_added_to_the_table_is_never_lost(self):
        server = self.server
        disks = server.new()
        table = disks.table

        def racing(calls=[]):
            calls.append(1)
            if len(calls) == 3:
                with open(server.root / 'etc/fstab', 'a') as handle:
                    handle.write('UUID=other-0001 /srv/other ext4 defaults 0 2\n')
            return table()
        disks.table = racing
        with self.assertRaises(REMOTE.Error) as raised:
            disks.apply({'op': 'apply', 'snapshot': server.state()[0]['snapshot'], 'action': {'kind': 'startup', 'device': 'dm-0', 'enable': True}})
        self.assertEqual(raised.exception.code, 'changed')
        self.assertIn('UUID=other-0001 /srv/other', server.table())
        self.assertNotIn('/srv/app', server.table())
        self.assertEqual([name for name in os.listdir(server.root / 'etc') if name.startswith('.fstab.nito-')], [])
        import fcntl
        held = os.open(server.root / 'etc/.fstab.nito.lock', os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(held, fcntl.LOCK_EX)
        before, sleeps = server.table(), []
        REMOTE.time.sleep, real = (lambda seconds: sleeps.append(seconds)), REMOTE.time.sleep
        try:
            server.refused(self, {'kind': 'startup', 'device': 'dm-0', 'enable': True}, 'refused')
        finally:
            REMOTE.time.sleep = real
            os.close(held)
        self.assertEqual((server.table(), len(sleeps)), (before, 50))
        server.apply({'kind': 'startup', 'device': 'dm-0', 'enable': True})
        self.assertIn('/srv/app', server.table())

    def test_startup_that_cannot_be_written_is_refused_before_mounting(self):
        server = self.server
        self.assertTrue(server.state()[1]['sdb2']['persist'])
        server.fstab(server.table(), 0o666)
        self.assertFalse(server.state()[1]['sdb2']['persist'])
        server.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/store', 'startup': True}, 'blocked')
        server.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/store', 'startup': 'yes'}, 'blocked')
        self.assertFalse(any(call[0] == 'mount' for call in server.calls))
        self.assertFalse((server.root / 'mnt/store').exists())
        state = server.apply({'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/store', 'startup': False})
        self.assertEqual({item['name']: item for item in state['devices']}['sdb2']['mounts'], ['/mnt/store'])
        other = Server(tempfile.mkdtemp(dir=self.folder.name))
        other.device('sdc').update(fs='xfs', uuid='33333333-CCCC')
        devices = other.state()[1]
        self.assertEqual((devices['sdb2']['persist'], devices['sdc']['persist'], devices['sdb1']['persist']), (False, False, True))
        other.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/store', 'startup': True}, 'blocked')

    def test_the_kernel_lists_are_required_and_mount_points_belong_to_root(self):
        server = self.server
        (server.root / 'mnt/shared').mkdir()
        (server.root / 'mnt/shared').chmod(0o777)
        server.refused(self, {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/shared/disk'}, 'invalid')
        (server.root / 'mnt/shared').chmod(0o755)
        foreign = server.new()
        foreign.owner = os.getuid() + 1
        with self.assertRaises(REMOTE.Error) as raised:
            foreign.apply({'op': 'apply', 'snapshot': foreign.state()['snapshot'], 'action': {'kind': 'mount', 'device': 'sdb2', 'point': '/mnt/shared/disk'}})
        self.assertEqual(raised.exception.code, 'invalid')
        self.assertFalse(any(call[0] == 'mount' for call in server.calls))
        (server.root / 'proc/swaps').unlink()
        self.assertFalse(server.new().state()['devices'][11]['swap'])
        (server.root / 'proc/swaps').mkdir()
        with self.assertRaises(REMOTE.Error):
            server.new().state()
        (server.root / 'proc/swaps').rmdir()
        (server.root / 'proc/self/mountinfo').write_text('')
        with self.assertRaises(REMOTE.Error) as raised:
            server.new().state()
        self.assertEqual(raised.exception.code, 'unsupported')
        (server.root / 'proc/self/mountinfo').unlink()
        with self.assertRaises(REMOTE.Error):
            server.new().state()

    def test_a_program_that_prints_without_end_is_stopped(self):
        code, output, error = REMOTE.command([sys.executable, '-c', 'import sys; sys.stdout.write("a" * 1000); sys.stderr.write("b" * 10)'])
        self.assertEqual((code, output, error), (0, b'a' * 1000, b'b' * 10))
        self.assertEqual(REMOTE.command([sys.executable, '-c', 'import sys; sys.stdout.write(sys.stdin.read().upper())'], b'typed')[1], b'TYPED')
        with self.assertRaises(REMOTE.Error) as raised:
            REMOTE.command([sys.executable, '-c', 'import sys\nwhile True: sys.stdout.write("x" * 65536)'], None, 60)
        self.assertEqual(str(raised.exception), 'A server command returned too much data.')
        with self.assertRaises(REMOTE.Error) as raised:
            REMOTE.command([sys.executable, '-c', 'import time; time.sleep(30)'], None, 1)
        self.assertEqual(raised.exception.code, 'timeout')

    def test_check_reads_without_writing(self):
        server = self.server
        state = server.apply({'kind': 'check', 'device': 'sda'})
        self.assertEqual((state['check']['device'], state['check']['ok']), ('sda', True))
        self.assertIn(['smartctl', '-H', '/dev/sda'], server.calls)
        server.health = 'SMART overall-health self-assessment test result: FAILED!\n'
        self.assertIs(server.apply({'kind': 'check', 'device': 'sda'})['check']['ok'], False)
        server.health = 'SMART support is: Unavailable - device lacks SMART capability.\n'
        self.assertIsNone(server.apply({'kind': 'check', 'device': 'sda'})['check']['ok'])
        server.refused(self, {'kind': 'check', 'device': 'sdb1'}, 'blocked')
        server.apply({'kind': 'unmount', 'device': 'sdb1'})
        state = server.apply({'kind': 'check', 'device': 'sdb1'})
        self.assertIn(['e2fsck', '-n', '-f', '/dev/sdb1'], server.calls)
        self.assertEqual((state['check']['ok'], state['check']['output']), (False, 'Inode 12 has an invalid extent'))

    def test_free_inodes(self):
        devices = self.server.state()[1]
        self.assertEqual((devices['sdb1']['inodes'], devices['sdb1']['inodes_free']), (1000, 250))
        self.assertEqual((devices['sdf1']['inodes'], devices['sdf1']['inodes_free']), (-1, -1))
        self.assertEqual(devices['sdc']['inodes_free'], -1)

    def test_check_of_a_whole_disk_without_smartctl_uses_the_file_system_check(self):
        server = Server(tempfile.mkdtemp(dir=self.folder.name), tools=tuple(tool for tool in TOOLS if tool != 'smartctl'))
        for item in server.devices:
            if item['name'] == 'sdc':
                item.update(fs='ext4', uuid='77777777-cccc')
        server.publish()
        self.assertIn('check', server.state()[1]['sdc']['actions'])
        server.apply({'kind': 'check', 'device': 'sdc'})
        self.assertIn(['e2fsck', '-n', '-f', '/dev/sdc'], server.calls)
        self.assertFalse(any(call[0] == 'smartctl' for call in server.calls))

    def test_command_closes_its_streams(self):
        import warnings
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', ResourceWarning)
            self.assertEqual(REMOTE.command([sys.executable, '-c', 'print(1)'])[:2], (0, b'1\n'))
            import gc
            gc.collect()
        self.assertEqual([item for item in caught if issubclass(item.category, ResourceWarning)], [])

    def test_a_changed_server_and_invalid_requests_are_refused(self):
        server = self.server
        old = server.state()[0]['snapshot']
        server.apply({'kind': 'unmount', 'device': 'sdb1'})
        server.refused(self, {'kind': 'format', 'device': 'sdb1', 'system': 'ext4'}, 'changed', old)
        for action in (None, {}, {'kind': 'erase', 'device': 'sdc'}, {'kind': 'format', 'device': 'loop0', 'system': 'ext4'},
                       {'kind': 'format', 'device': '../sdc', 'system': 'ext4'}, {'kind': 'format', 'device': 5}):
            server.refused(self, action, 'invalid')
        self.assertFalse(any(call[0].startswith('mkfs') for call in server.calls))
        (server.root / 'proc/self/mountinfo').write_text('x' * (8 * 1024 * 1024 + 2))
        with self.assertRaises(REMOTE.Error):
            server.new().state()

    def test_source_fits_the_transport_and_messages_are_fixed(self):
        source = (ROOT / 'src/server_disk_remote.py').read_text()
        self.assertLessEqual(len(source.encode()) + 8192, 96 * 1024)
        self.assertNotIn('shell=True', source)
        self.assertEqual(REMOTE.lsblk_value('a\\x20b'), 'a b')
        self.assertEqual(REMOTE.octal('/mnt/a\\040b'), '/mnt/a b')

if __name__ == '__main__':
    unittest.main()
