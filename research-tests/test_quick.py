import hashlib
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify


class LocalChecks(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        base = Path(tree.name)
        self.folder = base / 'export'
        self.folder.mkdir()
        self.script = 'server_example_remote.py'
        self.published = base / 'src' / self.script
        self.published.parent.mkdir()
        self.published.write_bytes(b'value = 1\n')
        self.original = b'# Original\nvalue = 1\n'
        self.release = {'embedded': {self.script: self.write_export(self.original)}}
        source = patch.object(verify.helpers, 'HELPERS', base)
        source.start()
        self.addCleanup(source.stop)

    def write_export(self, data):
        digest = hashlib.sha256(data).hexdigest()
        (self.folder / self.script).write_bytes(data)
        (self.folder / 'SHA256SUMS').write_bytes((digest + '  ' + self.script + '\n').encode())
        return digest

    def compare(self):
        with redirect_stdout(io.StringIO()):
            return verify.check_export(self.folder, self.release)

    def test_exact_export(self):
        self.assertEqual(self.compare(), {self.script: self.original})

    def test_regenerated_sums_do_not_replace_release_hashes(self):
        self.write_export(b'value = 2\n')
        with self.assertRaisesRegex(ValueError, 'differs from the release'):
            self.compare()

    def test_published_code_must_match(self):
        self.published.write_bytes(b'value = 2\n')
        with self.assertRaisesRegex(ValueError, 'published code'):
            self.compare()

    def test_damaged_file(self):
        (self.folder / self.script).write_bytes(b'value = 2\n')
        with self.assertRaisesRegex(ValueError, 'SHA256SUMS'):
            self.compare()

    def test_extra_file(self):
        (self.folder / 'extra').touch()
        with self.assertRaisesRegex(ValueError, 'extra files'):
            self.compare()

    def test_missing_manifest(self):
        (self.folder / 'SHA256SUMS').unlink()
        with self.assertRaisesRegex(ValueError, 'Missing'):
            self.compare()


if __name__ == '__main__':
    unittest.main()
