import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
CHECKS = ROOT / 'research-tests'
sys.dont_write_bytecode = True
sys.path[:0] = [str(CHECKS), str(ROOT / 'format' / 'tests')]

import reference_format5
import verify_helpers as helpers
import verify_release


def check_sources(release):
    if helpers.published_version() != release['version']:
        raise ValueError('README and release inventory disagree')
    files = release['sources']
    if not files:
        raise ValueError('Empty source inventory')
    for name, digest in files.items():
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or ROOT not in path.resolve().parents:
            raise ValueError('Missing or invalid source file: ' + name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('Source file changed: ' + name)
    print('PASS  %d published source and test files' % len(files))
    paths = sorted((helpers.HELPERS / 'src').glob('server_*_remote.py'))
    if not paths or [p.name for p in paths] != sorted(release['embedded']):
        raise ValueError('Unexpected server helper inventory')
    scripts = {}
    for path in paths:
        if path.relative_to(ROOT).as_posix() not in files:
            raise ValueError('Unlisted helper: ' + path.name)
        scripts[path.name] = path.read_bytes()
        compile(scripts[path.name], path.name, 'exec')
    print('PASS  %d server helpers compiled in memory' % len(scripts))
    reference_format5.validate_specification(ROOT / 'format')
    return scripts


def check_export(folder, release):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('Expected a directory exported by Nito -helpers')
    if {p.name for p in folder.iterdir()} != set(release['embedded']) | {'SHA256SUMS'}:
        raise ValueError('Missing or extra files in the helper export')
    scripts, sums, problems = helpers.read_helpers(folder)
    if problems:
        raise ValueError(problems[0])
    for name, digest in release['embedded'].items():
        if sums.get(name) != digest:
            raise ValueError('Export differs from the release: ' + name)
    if helpers.compare(scripts):
        raise ValueError('The export differs from the published code')
    print('PASS  %d embedded helpers match the release and published code' % len(scripts))
    return scripts


def main():
    parser = argparse.ArgumentParser(description='Check the public Nito files locally.')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--nito', type=Path, help='run a trusted Nito executable to compare its helpers')
    source.add_argument('--folder', type=Path, help='compare an existing Nito -helpers export')
    source.add_argument('--recovery', action='store_true', help='build and run backup tests with CMake')
    source.add_argument('--download', type=Path, help='check a package and its adjacent .ed2.asc with GnuPG')
    parser.add_argument('--sha256', help='expected SHA-256 from the download page')
    parser.add_argument('--full', action='store_true', help='also run Linux server helper tests')
    args = parser.parse_args()
    if (args.download is None) != (args.sha256 is None) or (args.download and args.full):
        parser.error('use --download FILE --sha256 HASH together, separately from --full')
    if args.recovery and args.full:
        parser.error('run --recovery and --full separately')
    if args.full and sys.platform != 'linux':
        parser.error('--full requires Linux. Omit it for cross-platform checks.')
    release = json.loads((CHECKS / 'release.json').read_text(encoding='utf-8'))
    version = 'Nito ' + release['version']
    print(version + ' | Local verification', flush=True)
    if args.download:
        verify_release.verify(args.download, Path(str(args.download) + '.ed2.asc'),
                              CHECKS / 'nito-release-ed25519.asc', release['ed25519'], args.sha256)
        print('PASS  Package checksum and Ed25519 signature')
        return
    scripts = check_sources(release)
    with tempfile.TemporaryDirectory(prefix='nito-check-') as tmp:
        base = Path(tmp)
        if args.recovery:
            build = str(base / 'build')
            print('Building temporary backup tests with CMake...', flush=True)
            subprocess.run(['cmake', '-S', str(CHECKS), '-B', build, '-DCMAKE_BUILD_TYPE=Release'], check=True)
            subprocess.run(['cmake', '--build', build, '--config', 'Release', '--parallel', '2'], check=True)
            subprocess.run(['ctest', '--test-dir', build, '-C', 'Release', '--output-on-failure',
                            '--no-tests=error'], check=True)
            print('PASS  Public files and backup recovery tests')
            return
        folder = args.folder
        if args.nito:
            installed, folder = helpers.export(args.nito.resolve(strict=True), base)
            if installed != version:
                raise ValueError('Expected %s, found %s' % (version, installed))
        if folder:
            scripts = check_export(folder, release)
        if args.full:
            print('Running Linux server helper tests...', flush=True)
            if not helpers.run_tests(scripts, base):
                raise ValueError('Server helper tests failed')
            print('PASS  Linux server helper suite')
    print('PASS  ' + ('Public files and embedded helpers' if folder else 'Public files only'))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, SyntaxError, ValueError, subprocess.SubprocessError) as error:
        sys.exit('FAIL  ' + str(error))
