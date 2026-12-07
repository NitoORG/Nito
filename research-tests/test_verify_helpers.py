import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'research-tests' / 'verify_helpers.py'

FAKE = textwrap.dedent('''\
    import hashlib, json, sys
    from pathlib import Path
    settings = json.loads((Path(__file__).resolve().parent / 'fake.json').read_text())
    source = Path(settings['source'])
    if sys.argv[1:] == ['-version']:
        print('Nito 9.99.99')
        sys.exit(0)
    if len(sys.argv) != 3 or sys.argv[1] != '-helpers':
        sys.exit(1)
    target = Path(sys.argv[2])
    target.mkdir()
    sums = ''
    for path in sorted(source.glob('server_*_remote.py')):
        data = ('# A comment that the published file does not carry.\\n' + path.read_text(encoding='utf-8')).encode()
        if settings.get('from'):
            data = data.replace(settings['from'].encode(), settings['to'].encode())
        (target / path.name).write_bytes(data)
        sums += hashlib.sha256(data).hexdigest() + '  ' + path.name + '\\n'
    (target / 'SHA256SUMS').write_text(sums + settings.get('extra', ''))
    ''')


class VerifyHelpersTests(unittest.TestCase):
    def check(self, extra=None, arguments=('--skip-tests',)):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'Nito'
            fake.write_text('#!' + sys.executable + '\n' + FAKE)
            fake.chmod(0o755)
            (Path(directory) / 'fake.json').write_text(json.dumps(dict(source=str(ROOT / 'server-helpers' / 'src'), **(extra or {}))))
            result = subprocess.run([sys.executable, str(SCRIPT), '--nito', str(fake), *arguments],
                                    capture_output=True, text=True, timeout=1800)
            return result.returncode, result.stdout + result.stderr

    def test_published_helpers_pass(self):
        code, output = self.check()
        self.assertEqual(code, 0, output)
        self.assertIn('NITO-HELPERS version="Nito 9.99.99" helpers=6 same=6 tests=skipped result=OK', output)
        self.assertIn('Published files: Nito ', output)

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

    def test_published_tests_run_against_the_exported_helpers(self):
        code, output = self.check({'from': "'--permanent'", 'to': "'--runtime'"}, ())
        self.assertEqual(code, 1, output)
        self.assertIn('tests=FAILED', output)


if __name__ == '__main__':
    unittest.main()
