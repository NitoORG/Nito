import argparse
import ast
import difflib
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / 'server-helpers'
sys.path.insert(0, str(Path(__file__).resolve().parent))
from publication_strip import strip_python


def published_version():
    match = re.search(r'\bNito (\d+\.\d+\.\d+)\b', (ROOT / 'README.md').read_text(encoding='utf-8'))
    return match.group(1) if match else 'unknown'


def isolated_environment(base):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': 'C.UTF-8', 'QT_QPA_PLATFORM': 'offscreen'}
    for name in ('SYSTEMROOT', 'WINDIR', 'COMSPEC'):
        if name in os.environ:
            env[name] = os.environ[name]
    for name in ('HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TMPDIR', 'TMP', 'TEMP',
                 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME'):
        folder = base / name.lower()
        folder.mkdir(mode=0o700, exist_ok=True)
        env[name] = str(folder)
    return env


def export(nito, base):
    env = isolated_environment(base)
    version = subprocess.run([str(nito), '-version'], cwd=base, env=env, capture_output=True, text=True,
                             encoding='utf-8', errors='replace', timeout=120)
    if version.returncode != 0 or not version.stdout.startswith('Nito '):
        raise SystemExit('This Nito does not support -version (Nito 1.05.95 or later is needed):\n' + version.stdout + version.stderr)
    target = base / 'helpers'
    result = subprocess.run([str(nito), '-helpers', str(target)], cwd=base, env=env, capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=120)
    if result.returncode != 0:
        raise SystemExit('Nito -helpers failed:\n' + result.stdout + result.stderr)
    return version.stdout.strip(), target


def read_helpers(folder):
    expected = sorted(path.name for path in (HELPERS / 'src').glob('server_*_remote.py'))
    sums = {}
    problems = []
    manifest = folder / 'SHA256SUMS'
    if manifest.is_symlink() or not manifest.is_file() or not 0 < manifest.stat().st_size <= 64 * 1024:
        return {}, {}, ['Missing or invalid SHA256SUMS']
    entries = {path.name for path in folder.glob('server_*_remote.py')}
    for name in sorted(entries - set(expected)):
        problems.append('Unexpected helper: ' + name)
    for line in manifest.read_bytes().decode('ascii', 'replace').splitlines():
        digest, separator, name = line.partition('  ')
        if not separator or not re.fullmatch(r'[0-9a-f]{64}', digest) or name in sums:
            problems.append('SHA256SUMS has an invalid line: ' + line[:80])
            continue
        sums[name] = digest
    if sorted(sums) != expected:
        problems.append('The helpers in Nito are not the published ones: ' + ', '.join(sorted(set(sums) ^ set(expected))))
    helpers = {}
    for name in expected:
        path = folder / name
        if path.is_symlink() or not path.is_file():
            problems.append('Missing: ' + name)
            continue
        if not 0 < path.stat().st_size <= 144 * 1024:
            problems.append('Invalid helper size: ' + name)
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != sums.get(name):
            problems.append('SHA256SUMS does not match ' + name)
        helpers[name] = data
    return helpers, sums, problems


def compare(helpers):
    differing = []
    for name, data in sorted(helpers.items()):
        published = (HELPERS / 'src' / name).read_text(encoding='utf-8')
        try:
            shipped = strip_python(data.decode('utf-8'))
            if shipped == published and ast.dump(ast.parse(data)) != ast.dump(ast.parse(published)):
                raise ValueError('The Python syntax trees differ')
        except (ValueError, SyntaxError, tokenize.TokenError, RecursionError) as error:
            differing.append(name)
            print('DIFFERENT  %s: %s' % (name, error))
            continue
        if shipped == published:
            print('same code  ' + name)
            continue
        differing.append(name)
        print('DIFFERENT  ' + name)
        diff = difflib.unified_diff(published.splitlines(), shipped.splitlines(), 'published/' + name, 'nito/' + name, lineterm='', n=1)
        for line in list(diff)[:40]:
            print('    ' + line)
    return differing


def run_tests(helpers, base):
    tree = base / 'tree'
    shutil.copytree(HELPERS / 'tests', tree / 'tests')
    (tree / 'src').mkdir(parents=True)
    for name, data in helpers.items():
        (tree / 'src' / name).write_bytes(data)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    result = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_*.py'],
                            cwd=tree, env=env, capture_output=True, text=True, timeout=3600)
    if result.returncode:
        print(result.stdout + result.stderr, file=sys.stderr)
    tail = (result.stdout + result.stderr).strip().splitlines()[-3:]
    print('Published tests against the helpers of this Nito: ' + ' | '.join(tail))
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description='Check that the server helpers inside a Nito are the published ones and pass the published tests.')
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--nito', type=Path, help='the Nito program (Nito, Nito.exe or Nito.app/Contents/MacOS/Nito)')
    source.add_argument('--folder', type=Path, help='a folder written by "Nito -helpers <folder>"')
    parser.add_argument('--skip-tests', action='store_true', help='only compare the helpers')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='nito-helpers-') as directory:
        base = Path(directory)
        version = 'unknown version'
        folder = args.folder
        if args.nito:
            version, folder = export(args.nito.resolve(strict=True), base)
        try:
            helpers, sums, problems = read_helpers(folder.resolve(strict=True))
        except OSError as error:
            helpers, sums, problems = {}, {}, [str(error)]
        print(version)
        print('Published files: Nito ' + published_version())
        if args.nito and version != 'Nito ' + published_version():
            problems.append('Nito version does not match the published release')
        for name in sorted(sums):
            print(sums[name] + '  ' + name)
        for problem in problems:
            print('PROBLEM    ' + problem)
        differing = compare(helpers)
        tests = 'skipped'
        if not args.skip_tests and not problems and not differing:
            tests = 'passed' if run_tests(helpers, base) else 'FAILED'
        ok = not problems and not differing and tests != 'FAILED'
        print('NITO-HELPERS version="%s" helpers=%d same=%d tests=%s result=%s'
              % (version, len(helpers), len(helpers) - len(differing), tests, 'OK' if ok else 'FAILED'))
        if differing:
            print('A difference can mean that this checkout belongs to another release than the Nito you tested: '
                  'use the commit whose README names the version of that Nito.')
        return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
