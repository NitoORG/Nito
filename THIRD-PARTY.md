# Third-party software

Nito is built with software of others. Their licences apply to those parts and
are not limited by the Nito Freeware License.

## Where the source is

Look for the **third-party source package** under [GitHub Releases](https://github.com/NitoORG/Nito/releases). The files follow this naming convention.

```
Nito-<version>-third-party-sources.tar.gz
Nito-<version>-third-party-sources.tar.gz.sha256
```

It holds, for each library, the upstream source archives with their original
signatures where upstream provides them, the patches Nito applies, the licence
texts and the JSON manifests (`SOURCES.json`, `PATCHES.json`, ...) with versions,
download addresses and SHA-256 values. It is made from Nito's dependency bundle
with [`tools/make-third-party-sources.sh`](tools/make-third-party-sources.sh).

## Qt (LGPL-3.0)

Nito links Qt dynamically. You may replace the Qt libraries next to Nito with your
own build. The matching Qt sources and Nito's Qt build materials are in the
package under `third_party/qt6/source/`.

## Main components

| Component | Used for | Licence |
| --- | --- | --- |
| Qt 6 | Interface | LGPL-3.0 |
| OpenSSL 3.5 | Cryptography, TLS, certificates | Apache-2.0 |
| OpenSSH | SSH on Windows | BSD-style |
| rpgp (`pgp`) and RustCrypto crates | OpenPGP | Apache-2.0 / MIT |
| libpq (17.12, 18.7, 19.0) | PostgreSQL client | PostgreSQL License |
| qrcodegen and quirc | QR code generation and scanning | MIT / ISC |
| libvterm | Terminal emulation | MIT |
| tree-sitter and grammars | Editor | MIT |
| libfido2, libcbor | Security keys | BSD-2-Clause / MIT |
| Go standard library, x/crypto, x/sys, go-winio | Network helper | BSD-3-Clause / MIT |
| NSIS | Windows installer | zlib / CPL |

The complete list with exact versions is in the manifests inside the package.
