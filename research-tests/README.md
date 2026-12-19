# Reproduce Nito's public checks

Run these commands from the root of the public Nito checkout. The tests use published fixtures and a local copy of a release. No personal vault, server, password or signing key is needed. The reader and release checks are separate experiments. Record the commit and the exact package you tested.

## Start here

Use Python 3.8 or later. On Windows replace `python3` with `py -3`.
The default check uses the standard library. Run each command separately.

| Command | Scope |
| --- | --- |
| `python3 verify.py` | Check public source hashes, compile 14 scripts without executing them, and verify 35 frozen files plus the specification |
| `python3 verify.py --nito "/path/to/Nito"` | Also compare the embedded scripts and version with the 1.07.58 inventory |
| `python3 verify.py --folder "/path/to/export"` | Compare a previously exported folder without running Nito |
| `python3 verify.py --full` | Run the Linux helper suite against the published scripts |
| `python3 verify.py --nito "/path/to/Nito" --full` | Run the Linux suite against the verified export |
| `python3 verify.py --recovery` | Compile the backup reader and writer, run CTest, then remove the build directory |
| `python3 verify.py --download "path/to/package" --sha256 "expected-digest"` | Verify the download with GnuPG and the Ed25519 signature stored alongside the file |

A nonzero exit means the check failed or a requirement is missing. Review any skips separately.
The inventory and verifier come from the same checkout. Trust its origin before running code.
A matching inventory detects file changes but cannot establish who published the checkout.
The comparison covers only the exported scripts. The package check covers the supplied bytes
and signer, independently of the name of the package or the version printed by the tool.

## 1. Read a frozen backup with the C++ implementation

Build on Linux with CMake 3.21+, a C++20 compiler, Qt 6 Core development files, OpenSSL 3.2+ development files with the Argon2id provider available, and Python 3. For the quick build, run `python3 verify.py --recovery`. The optional independent encoder also needs Python cryptography with Argon2id. Debian 13 packages include g++, cmake, make, qt6-base-dev, libssl-dev, python3 and python3-venv. On systems with an older cryptography, create a virtual environment and install the version used below.

```sh
git rev-parse HEAD
python3 -m venv .venv-reader
.venv-reader/bin/pip install --only-binary=:all: cryptography==50.0.0
.venv-reader/bin/python format/tests/reference_format5.py --require-cryptography
cmake -S research-tests -B build-public-reader -DCMAKE_BUILD_TYPE=Release
cmake --build build-public-reader --parallel 2
ctest --test-dir build-public-reader -V --no-tests=error
```

| CTest case | Input and independent observation | Expected outcome |
| --- | --- | --- |
| frozen_inputs | Hashes of the specification and existing fixtures, checked against the public release inventory | Hashes match before any reader scenario starts |
| backup_intact | Read three records from the published purpose-1 backup and compare each byte with its separate plaintext file | Healthy, all three authenticated, 1,310,949 bytes match and zero blocks repaired |
| backup_repair | Repeat the same reads on the published damaged copy | Repaired, a positive repair count, and exactly the same bytes across all three records |
| backup_relock | Read all records successfully, then try a different valid-length password on the same reader instance and request each previous record | WrongPassword, empty inventory, zero delivery callbacks, and all three read attempts fail |
| backup_spread | Write 40 synthetic records, then test 20 samples each of 2%, 3%, 4% and 5% sector loss and 20 samples with 1,000 individual bit changes | All 100 cases recover all 40 records, with 4,000 byte-for-byte comparisons |

The driver links the existing public reader and crypto sources. The input callback exposes a read-only buffer. No private headers, desktop build system, substitute reader or test-only crypto mode is used. It checks full byte equality, so success requires more than a health flag or a record count. Tests cover this example of recoverable damage. They do not measure erasure resistance, all damage patterns, the UI, or whether the release binary was built from this commit. All example passwords and plaintext in these fixtures are intentionally public.

## 2. Verify a downloaded release with GnuPG

The short command uses the [public Ed25519 key](nito-release-ed25519.asc) and [fingerprint](release.json)
in this repository. Save the detached signature as the full package name followed by `.ed2.asc`.
For an independent check with your own trusted copy of the key, use the commands below.

Download a package, its detached **Ed25519** signature and the public release key. Obtain the expected SHA-256 for that exact filename and the full primary fingerprint. Confirm the fingerprint independently where possible. If every value comes from the same website, the result establishes consistency with that website's key. It cannot establish independent key ownership.

Set `PACKAGE` and `SIGNATURE` to the downloaded file paths. Set `FINGERPRINT`
to the full release key fingerprint and `SHA256` to the digest for that
specific download.

```sh
python3 research-tests/verify_release.py \
  "$PACKAGE" "$SIGNATURE" nito-release-ed25519.asc \
  --primary-fingerprint "$FINGERPRINT" --sha256 "$SHA256"
```

The check uses an isolated keyring and makes no network requests. It copies the artifact once, verifies its digest and detached signature against the supplied primary fingerprint, appends one byte to the temporary copy and requires GnuPG to report BADSIG. The original stays unchanged. Allow free temporary space equal to the package size. A mismatched digest, wrong signer, bad signature, unavailable GnuPG or unexpected acceptance of the changed copy exits nonzero. This example does not validate the separate ML-DSA-87+Ed448 signature.

## 3. Exercise an installed Linux release

After verifying the package, extract it as an ordinary user. Run its bundled self-test under a disposable account or in a VM. The following example isolates the home and temporary directories on Linux. It does not sandbox the binary. The suite can take several minutes and can need local TCP/IPC sockets. Keep the log when it exits nonzero.

```sh
(
  set -eu
  bin=$(realpath /path/to/Nito)
  log=$(mktemp "${PWD}/nito-testrun.XXXXXX")
  printf 'Log: %s\n' "$log"
  d=$(mktemp -d)
  trap 'rm -rf -- "$d"' EXIT
  cd "$d"
  mkdir -m 700 home tmp run
  env -i PATH=/usr/bin:/bin LANG=C.UTF-8 QT_QPA_PLATFORM=offscreen \
    HOME="$d/home" TMPDIR="$d/tmp" XDG_RUNTIME_DIR="$d/run" \
    XDG_CONFIG_HOME="$d/config" XDG_DATA_HOME="$d/data" \
    XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state" \
    timeout -k 8 600 "$bin" -testrun >"$log" 2>&1 || { code=$?; cat "$log"; exit "$code"; }
  cat "$log"
)
```

Report the exit status, all FAIL and SKIP cases and the NITO-TESTRUN summary. These are checks implemented by the product. They complement external controls. A skipped physical security key has not been tested. A failed runtime check must remain visible even if a platform restriction is suspected.

## 4. Check what the source packager publishes

Run `python3 research-tests/test_publication.py` on Linux with GNU tar, gzip, sha256sum and sh. The test passes two synthetic input bundles to the real packaging script, reads the final archive without extracting it, and compares its complete regular-file inventory and exact dependency bytes with the expected set. The test also checks the Qt licence exception and recomputes the published archive checksum. It creates everything in a temporary directory. This checks packaging scope on ordinary trusted build inputs. Review the dependency tree and its licences before every real release.

## 5. Check the server helpers inside your Nito

Match `Nito -version` to the [public inventory](release.json). Nito 1.07.58 has 14 helpers.
Use `verify.py` for exact release hashes. The lower-level tool below compares code after
removing comments, so it can also explain a difference in the original files.

```sh
python3 research-tests/verify_helpers.py --nito /path/to/Nito
```

To check a different machine, export the files there with
`Nito -helpers <new-or-empty-folder>`. Transfer that folder, including
`SHA256SUMS`, and run the following command on Linux.

```sh
python3 research-tests/verify_helpers.py --folder /path/to/export
```

The tool checks the file list and SHA-256 values, then removes Python
comments with [publication_strip.py](publication_strip.py). It preserves
text inside multiline strings, including embedded shell scripts.
It also compares the Python syntax trees before running any exported code.
The published tests run against a temporary copy of the exported helpers
only if the checks pass. Use `--skip-tests` to compare files only.

For a successful full check, the last line includes
`helpers=14 same=14 tests=passed result=OK`. The folder alone contains
no version number. This comparison checks the embedded helpers and does
not authenticate the rest of the application.
