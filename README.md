<h1 align="center"><img src="docs/images/nito.svg" width="44" alt="" valign="middle"> Nito</h1>
<p align="center"><strong>Open components and verification tools for Nito 1.07.58</strong></p>
<p align="center">
  <a href="https://nito.org/#download">Download Nito</a> ·
  <a href="research-tests/README.md">Verification guide</a> ·
  <a href="https://github.com/NitoORG/Nito/actions/workflows/verify.yml">Test runs</a> ·
  <a href="SECURITY.md">Report a security issue</a>
</p>

Nito brings SSH, file transfers, remote editing and database management into one desktop app.
Here you can inspect the scripts Nito sends to a server, compare them with your installation
and test how Nito recovers a damaged backup.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/nginx-dark.webp">
    <img width="49%" src="docs/images/nginx-light.webp" alt="Nito managing Nginx websites and proxies on a demo server">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/postgresql-dark.webp">
    <img width="49%" src="docs/images/postgresql-light.webp" alt="Nito running a PostgreSQL query on a sample database">
  </picture>
</p>

## Quick check

Open a terminal in the extracted repository and run this command with Python 3.8 or later.

```sh
python3 verify.py
```

On Windows, use `py -3 verify.py`. The check runs offline with the Python standard library.
It compares the published source files with the [release inventory](research-tests/release.json),
compiles all 14 server scripts in memory and checks the format specification and 35 test files.

**`PASS  Public files only`** means the local files match this checkout’s inventory.
To check a download or an installed copy, choose the relevant test below.

<details>
<summary><strong>Compare the scripts in your Nito installation</strong></summary>

Use a trusted copy of Nito 1.07.58. Replace the example path with the path to your executable.

```sh
python3 verify.py --nito "/path/to/Nito"
```

```powershell
py -3 verify.py --nito "C:\Program Files\Nito\Nito.exe"
```

The tool runs `-version` and `-helpers` in a temporary directory. It checks the original
bytes against the release inventory, then compares the published code and Python syntax trees.
A match covers the embedded scripts only. You can also use `--folder` with an existing export.

</details>

<details>
<summary><strong>Verify a downloaded package before opening it</strong></summary>

Save the package and its Ed25519 signature from [Downloads](https://nito.org/#download)
in the same directory. With GnuPG installed, replace both example values below.

```sh
python3 verify.py --download "path/to/package" --sha256 "64-hexadecimal-characters"
```

The verifier reads `package.ed2.asc` next to `package` and checks the SHA-256 digest
and signature without running the download. Confirm the [release key](https://nito.org/#keys)
fingerprint independently.

```text
4C7A 6C82 9A08 9D46 BE5C  A32D 66EF B66F CED8 61BD
```

This command checks the Ed25519 signature. The separate ML-DSA-87+Ed448 signature can be verified in Nito.

</details>

<details>
<summary><strong>Run the Linux server tests</strong></summary>

```sh
python3 verify.py --full
```

The tests use local fixtures. To run them against a matching installed copy, add
`--nito "/path/to/Nito"`. See the [tool requirements](server-helpers/README.md)
for OpenSSH and other platform checks. The summary reports skipped tests.

</details>

## What you can inspect

| Component | What to look for |
| --- | --- |
| [Server management](server-helpers/) | The Python scripts used for Nginx, mail, PostgreSQL, Valkey, SSH and system administration |
| [Backup format](format/) | The NITOENC5 reader, writer, specification and independent Python encoder |
| [OpenPGP](openpgp/) | The Rust signing and encryption backend and its dependency patches |
| [SSH keys](ssh-keys/) · [SFTP](sftp/) | Host verification, key handling, file transfers and checksums |
| [Network](network/) | The Go SOCKS5 relay and its local connection to Nito |
| [Security](security/) · [Vault](vault/) | Secret handling, process restrictions, password generation and archive code |

### Can a damaged backup be recovered?

The [recovery test](format/tests/test_format_spread.cpp) creates 40 sample records and
damages copies of the archive in 100 ways. Each case must recover every record and match
every original byte. A separate test checks that a failed password attempt clears access
to previously opened records.

```sh
python3 verify.py --recovery
```

This builds the public tests in a temporary directory. See the [build requirements](research-tests/README.md)
or run **Verify Nito** from [Actions](https://github.com/NitoORG/Nito/actions/workflows/verify.yml) in your fork.

## Scope and licence

This repository publishes selected components. The desktop interface and application build
system remain private. The complete app is available free for personal and business use
from [nito.org](https://nito.org/) under the Nito Freeware License.

The published code uses the [Apache License 2.0](LICENSE) unless stated otherwise.
[Third-party code](THIRD-PARTY.md) retains its own licences. See [NOTICE](NOTICE)
for the Nito name and logo.
