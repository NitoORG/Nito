# Nito: open components

[nito.org](https://nito.org) · Nito 1.06.20

Nito is a partially open source project, and its source will be opened gradually.

Open source code includes, but is not limited to, the components that can be used
and checked on their own. the encrypted file format, the OpenPGP backend, the
network helper, the helper scripts Nito runs on your servers and security building
blocks, as well as all code that must be open according to the licences of the
third-party software Nito uses.

The Nito application itself (interface, Dashboard, Vault, Terminal, Files, Editor,
Manage server windows and the build system) stays closed source. It is freeware for
individuals and companies and is distributed only through
[nito.org](https://nito.org). This repository cannot be used to build Nito.

## Why this repository exists

So you do not have to take our word for it. You can check:

- **what Nito runs on your server** when you use Manage server: the Python helpers,
  with their tests, and a check that the helpers inside *your* Nito are the same code
  and pass those tests;
- **how your data is encrypted**: the frozen NITOENC5 specification, the reader and
  writer, and an independent Python encoder that reproduces the published test
  files byte for byte;
- **how files are signed, verified and encrypted**: the OpenPGP backend (RFC 9580,
  post-quantum ML-DSA / ML-KEM) and every patch applied to its dependencies;
- **how network traffic leaves Nito** through a SOCKS5 proxy;
- **how secrets are handled in memory** and how the ssh command line is hardened;
- **how SSH keys and host keys are checked**, and how Files talks SFTP.

## Contents

| Folder | What it is | Language |
| --- | --- | --- |
| [`format/`](format/) | NITOENC5 encrypted container: specification, core reader/writer, independent reference encoder and frozen test files | C++ (Qt Core, OpenSSL), Python |
| [`openpgp/`](openpgp/) | OpenPGP backend used for Sign, Verify, Encrypt and Decrypt, plus the patches Nito applies to its dependencies | Rust |
| [`network/`](network/) | Network helper: SOCKS5 transport and the private channel to Nito | Go |
| [`server-helpers/`](server-helpers/) | The scripts Manage server sends to a server (SSH Key, Users, Disks, Network, Updates, Firewall, Services, Logs, Swap, sudo setup), with tests | Python 3 |
| [`security/`](security/) | Secure memory, Linux Landlock sandbox for helper processes, hardened ssh command line, guard for shared ssh connections | C++ |
| [`sftp/`](sftp/) | Nito's own SFTP client used by Files and the Editor | C++ |
| [`ssh-keys/`](ssh-keys/) | OpenSSH key format and validation, built-in key generator glue, `authorized_keys` model, trusted host keys | C++, C |
| [`vault/`](vault/) | Password generator, CSV import/export, encrypted `.nito` archives | C++ |
| [`third_party/`](third_party/) | Source of the smaller libraries compiled into Nito: libvterm, OpenSSH key-generator files, libfido2, libcbor, zlib, libudev-zero, tree-sitter runtime, each under its own licence | C |
| [`tools/`](tools/) | Script that makes the third-party source package | Shell |

Most C++ components depend on the desktop application. The public backup reader
can be built separately. See [reproducible checks](research-tests/README.md)
for byte-level recovery, wrong-password and release-signature tests. The
[public workflow](.github/workflows/verify.yml) covers the format encoder, C++ backup reader, source-package contents
and the server helper tests on Python 3.8 and 3.13.

## Check it yourself

Run each command from the repository root.

```sh
python3 format/tests/reference_format5.py --require-cryptography
(cd server-helpers && python3 -m unittest discover -s tests -p 'test_*.py')
python3 research-tests/verify_helpers.py --nito /path/to/Nito
(cd openpgp && cargo check --locked)
(cd network && go vet ./... && go test -count=1 ./...)
```

The helper check needs Nito 1.05.95 or later: it runs `Nito -helpers`, compares the helpers inside
that Nito with `server-helpers/src` and runs the published tests against them. Use the commit of this
repository whose README names the version that `Nito -version` prints; the check reports both versions. The encoder needs Python cryptography with Argon2id (setup in the linked guide). Cargo check compiles the
backend. Its full test suite additionally uses upstream sample files from the
matching third-party source package. See [openpgp](openpgp/README.md).

To check that a Nito download is genuine, use the SHA-256 and GPG signatures next to
each download on [nito.org](https://nito.org).

## Third-party software

Nito uses Qt (LGPL-3.0), OpenSSL, OpenSSH, libvterm, tree-sitter, rpgp, libfido2 and
other libraries. The smaller ones are in [`third_party/`](third_party/); their complete corresponding source code, licence texts and the
patches Nito applies are published as the **third-party source package** under
[Releases](../../releases), one package per Nito version. See
[THIRD-PARTY.md](THIRD-PARTY.md).

## Licence

The code in this repository is licensed under the [Apache License 2.0](LICENSE),
unless a file or folder says otherwise. Everything in `third_party/` and
`openpgp/patches/ml-dsa` keeps its own licence.

This licence covers only the files in this repository. The Nito application is
licensed under the Nito Freeware License, which gives no right to its source code.
The name "Nito" and the Nito logo are not licensed under Apache-2.0; see [NOTICE](NOTICE).

## Security

Found a problem? See [SECURITY.md](SECURITY.md).
