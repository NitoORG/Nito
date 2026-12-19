import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "make-third-party-sources.sh"


def bundle(path, files):
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo("Nito/" + name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))


class Publication(unittest.TestCase):
    def test_inventory(self):
        keep = {"third_party/example/SOURCE.txt": b"public origin\n",
                "third_party/postgresql/SOURCES.json": b"{}",
                "third_party/quirc/LICENSE": b"license",
                "third_party/qrcodegen/qrcodegen.c": b"source"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root / "part1.gz", root / "part2.gz"
            bundle(first, {**keep,
                           "src/example.cpp": b"synthetic application placeholder\n",
                           "notes.txt": b"synthetic release note\n"})
            keep["third_party/qt6/6.1/linux/licenses/LICENSE"] = b"public license\n"
            bundle(second, {"third_party/qt6/6.1/linux/licenses/LICENSE":
                            keep["third_party/qt6/6.1/linux/licenses/LICENSE"],
                            "third_party/qt6/6.1/linux/bin/tool": b"synthetic binary",
                            "third_party/network/prebuilt/tool": b"synthetic binary"})
            subprocess.run(["sh", str(SCRIPT), "0.0", str(first), str(second)], cwd=root,
                           check=True, timeout=30, stdout=subprocess.PIPE)
            prefix = "Nito-0.0-third-party-sources"
            out = root / (prefix + ".tar.gz")
            with tarfile.open(out, "r:gz") as archive:
                files = {}
                for entry in archive:
                    if entry.isdir():
                        continue
                    self.assertTrue(entry.isfile() and entry.name.startswith(prefix + "/"), entry.name)
                    name = entry.name[len(prefix) + 1:]
                    self.assertNotIn(name, files)
                    files[name] = archive.extractfile(entry).read()
            self.assertEqual(set(files), {*keep, "README.txt"})
            for name, data in keep.items():
                self.assertEqual(files[name], data)
            self.assertEqual((root / (out.name + ".sha256")).read_text().split(),
                             [hashlib.sha256(out.read_bytes()).hexdigest(), out.name])


if __name__ == "__main__":
    unittest.main(verbosity=2)
