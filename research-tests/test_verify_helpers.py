import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

from publication_strip import strip_python
from verify_helpers import published_version

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'research-tests' / 'verify_helpers.py'

FAKE = textwrap.dedent('''\
    import hashlib, json, sys
    from pathlib import Path
    settings = json.loads((Path(__file__).resolve().parent / 'fake.json').read_text())
    source = Path(settings['source'])
    if sys.argv[1:] == ['-version']:
        print('Nito ' + settings['version'])
        sys.exit(0)
    if len(sys.argv) != 3 or sys.argv[1] != '-helpers':
        sys.exit(1)
    target = Path(sys.argv[2])
    target.mkdir()
    sums = ''
    for path in sorted(source.glob('server_*_remote.py')):
        data = ('# A comment that the published file does not carry.\\n' + path.read_text(encoding='utf-8')).encode()
        if settings.get('encoding'):
            data = b'# coding: invalid-encoding\\n' + data
        if settings.get('from'):
            data = data.replace(settings['from'].encode(), settings['to'].encode())
        (target / path.name).write_bytes(data)
        sums += hashlib.sha256(data).hexdigest() + '  ' + path.name + '\\n'
    if settings.get('unexpected'):
        (target / 'server_extra_remote.py').write_bytes(b'pass')
    if not settings.get('no_manifest'):
        (target / 'SHA256SUMS').write_text(sums + settings.get('extra', ''))
    ''')


class VerifyHelpersTests(unittest.TestCase):
    def check(self, extra=None, arguments=('--skip-tests',)):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'Nito'
            fake.write_text('#!' + sys.executable + '\n' + FAKE)
            fake.chmod(0o755)
            (Path(directory) / 'fake.json').write_text(json.dumps({'source': str(ROOT / 'server-helpers' / 'src'), 'version': published_version(), **(extra or {})}))
            result = subprocess.run([sys.executable, str(SCRIPT), '--nito', str(fake), *arguments],
                                    capture_output=True, text=True, timeout=1800)
            return result.returncode, result.stdout + result.stderr

    def test_published_helpers_pass(self):
        code, output = self.check()
        self.assertEqual(code, 0, output)
        version = published_version()
        self.assertRegex(version, r'^\d+\.\d+\.\d+$')
        count = len(list((ROOT / 'server-helpers' / 'src').glob('server_*_remote.py')))
        self.assertGreaterEqual(count, 14)
        self.assertIn(f'NITO-HELPERS version="Nito {version}" helpers={count} same={count} tests=skipped result=OK', output)
        self.assertIn('Published files: Nito ' + version, output)

    def test_other_version_is_rejected(self):
        code, output = self.check({'version': '0.00.00'}, ())
        self.assertEqual(code, 1, output)
        self.assertIn('tests=skipped result=FAILED', output)

    def test_damaged_checksum_list_is_reported(self):
        code, output = self.check({'extra': 'not a checksum line\n'})
        self.assertEqual(code, 1, output)
        self.assertIn('PROBLEM    SHA256SUMS has an invalid line: not a checksum line', output)
        self.assertNotIn('Traceback', output)

    def test_changed_code_is_found(self):
        code, output = self.check({'from': "'--permanent'", 'to': "'--runtime'"})
        self.assertEqual(code, 1, output)
        self.assertIn('DIFFERENT  server_system_remote.py', output)
        self.assertIn('result=FAILED', output)

    def test_differing_scripts_are_not_executed(self):
        code, output = self.check({'from': "'--permanent'", 'to': "'--runtime'"}, ())
        self.assertEqual(code, 1, output)
        self.assertIn('tests=skipped result=FAILED', output)

    def test_export_inventory(self):
        for setting in ('unexpected', 'no_manifest', 'encoding'):
            with self.subTest(setting=setting):
                code, output = self.check({setting: True}, ())
                self.assertEqual(code, 1, output)
                self.assertIn('tests=skipped result=FAILED', output)
                self.assertNotIn('Traceback', output)

    def test_script_text_is_preserved(self):
        script = "value = '''line\n#literal\n\n\nend'''\n"
        self.assertEqual(strip_python('#comment\n' + script), script)
        self.assertNotEqual(strip_python(script), strip_python(script.replace('#literal', '#changed')))

    def test_published_tests_run_against_the_exported_helpers(self):
        code, output = self.check(arguments=())
        self.assertEqual(code, 0, output)
        self.assertIn('tests=passed result=OK', output)


if __name__ == '__main__':
    unittest.main()
