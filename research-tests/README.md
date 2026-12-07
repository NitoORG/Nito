# Reproduce Nito's public checks

Run these commands from the root of the public Nito checkout. The tests use published fixtures and a local copy of a release. No personal vault, server, password or signing key is needed. The reader and release checks are separate experiments. Record the commit and the exact package you tested.

## 1. Read a frozen backup with the C++ implementation

Build on Linux with CMake 3.21+, a C++20 compiler, Qt 6 Core development files, OpenSSL 3.2+ development files with the Argon2id provider available, and Python 3. The independent encoder also needs Python cryptography with Argon2id. Debian 13 packages include g++, cmake, make, qt6-base-dev, libssl-dev, python3 and python3-venv. On systems with an older cryptography, create a virtual environment and install the version used below.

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

The driver links the existing public reader and crypto sources. The input callback exposes a read-only buffer. No private headers, desktop build system, substitute reader or test-only crypto mode is used. It checks full byte equality, so success requires more than a health flag or a record count. Tests cover this example of recoverable damage. They do not measure erasure resistance, all damage patterns, the UI, or whether the release binary was built from this commit. All example passwords and plaintext in these fixtures are intentionally public.

## 2. Verify a downloaded release with GnuPG

Download a package, its detached **Ed25519** signature and the public release key. Obtain the expected SHA-256 for that exact filename and the full primary fingerprint. Confirm the fingerprint independently where possible. If every value comes from the same website, the result establishes consistency with that website's key. It cannot establish independent key ownership.

Example for the Linux x86_64 tarball of 1.05.72. Put the three downloaded files in the current directory. If downloading the signature from the browser changes the filename, adjust the second argument.

```sh
python3 research-tests/verify_release.py \
  nito-1.05.72-r572-x86_64.tar.gz \
  nito-1.05.72-r572-x86_64.tar.gz.asc \
  nito-release-ed25519.asc \
  --primary-fingerprint 4C7A6C829A089D46BE5CA32D66EFB66FCED861BD \
  --sha256 5c7193265a3a54fbbce72936d513856bd7273be23389e25aa9a85bf96be3de91
```

The check uses an isolated keyring and makes no network requests. It copies the artifact once, verifies its digest and detached signature against the supplied primary fingerprint, appends one byte to the temporary copy and requires GnuPG to report BADSIG. The original stays unchanged. Allow free temporary space equal to the package size. A mismatched digest, wrong signer, bad signature, unavailable GnuPG or unexpected acceptance of the changed copy exits nonzero. This example does not validate the separate ML-DSA-87+Ed448 signature.

## 3. Exercise an installed Linux release

After verifying the package, extract it as an ordinary user. Run its bundled self-test under a disposable account or in a VM. The following example isolates the home and temporary directories on Linux. It does not sandbox the binary. The suite can take several minutes and can need local TCP/IPC sockets. Keep the log when it exits nonzero.

```sh
(
  set -eu
  bin=$(realpath ./nito-1.05.72-r572/Nito)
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

Manage server sends one of six Python helpers to your server. From Nito 1.05.95 on, `Nito -helpers <new or empty folder>` writes them exactly as Nito sends them, with `SHA256SUMS`, and `-testrun` reports the same SHA-256 values. Use the commit of this repository whose README names the version that `Nito -version` prints (`git log --oneline -S "Nito 1.05.99" -- README.md` finds it), then run:

```sh
python3 research-tests/verify_helpers.py --nito /path/to/Nito
```

| Step | Expected outcome |
| --- | --- |
| `Nito -version` and `Nito -helpers` in a temporary home | Six helpers and `SHA256SUMS` whose values match the files |
| Remove comments with `publication_strip.py`, compare with `server-helpers/src` | `same code` for all six |
| Run `server-helpers/tests` against the helpers from your Nito | All tests pass |

The last line is `NITO-HELPERS ... result=OK`; any other result exits nonzero and names the helper and the first differing lines. On Windows or macOS without Python next to Nito, run `Nito -helpers <folder>` there and pass `--folder <folder>` on any machine. `research-tests/test_verify_helpers.py` checks that the comparison finds a changed line. The published files are made from Nito's source with `publication_strip.py`; the rules are in that file. This shows what Nito sends to a server. It does not show how the rest of the binary was built.

## Sharing results

Include the commit, package filename and SHA-256, OS and architecture, compiler/Qt/OpenSSL/GnuPG versions, exact commands, exit codes and observed versus expected results. Review logs before publishing them. Never include a real vault, private key, production hostname or password.
