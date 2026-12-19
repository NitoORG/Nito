# Third-party code

Nito is built on open source software of others, and that source is published here
gradually.

Third-party code includes, but is not limited to, the libraries that are compiled
into Nito, such as terminal emulation, security-key support, cryptographic
components and the parsing runtime of the Editor, as well as all code that must be
published according to their licences. Larger libraries (Qt, OpenSSL, PostgreSQL, the Rust
crates, the tree-sitter grammars and the Linux runtime libraries) are published in
full in the third-party source package attached to every
[release](../../../releases).

All code in this folder stays under its own licence. The Apache-2.0 licence of this
repository does not apply to it.

| Folder | Component | Version | Used for | Licence | Changes by Nito |
| --- | --- | --- | --- | --- | --- |
| [`libvterm/`](libvterm/) | libvterm | 0.3.3 | Nito Terminal screen emulation | MIT | `windows-visibility.patch` (Windows build only) |
| [`openssh/`](openssh/) | OpenSSH portable, selected files | 10.6p2 | Built-in SSH key generator: bcrypt_pbkdf and Blowfish for passphrase-protected keys, libcrux primitives | BSD-style, see `LICENCE`, `LIBCRUX-LICENSE` | none |
| [`fido2/libfido2-1.17.0/`](fido2/libfido2-1.17.0/) | libfido2 | 1.17.0 | Built-in SSH key generator: security keys (FIDO2) | BSD-2-Clause | none |
| [`fido2/libcbor-0.13.0/`](fido2/libcbor-0.13.0/) | libcbor | 0.13.0 | CBOR for libfido2 | MIT | none |
| [`fido2/zlib-1.3.2/`](fido2/zlib-1.3.2/) | zlib | 1.3.2 | Compression for libfido2 | zlib | `patches/CVE-2026-85091.patch` (upstream fix, already applied) |
| [`fido2/libudev-zero-1.0.3/`](fido2/libudev-zero-1.0.3/) | libudev-zero | 1.0.3 | Device discovery for libfido2 on Linux | ISC | none |
| [`tree-sitter/runtime/`](tree-sitter/runtime/) | tree-sitter runtime | 0.27.1 | Syntax checks in the Editor | MIT | none |
| [`qrcodegen/`](qrcodegen/) | Nayuki QR Code generator | 1.8.0 | QR code generation | MIT | none |
| [`quirc/`](quirc/) | quirc | 1.2 | QR code scanning | ISC | none |

Each component has a JSON manifest with its upstream source. The QR
libraries reference the source directories for their release tags.
PostgreSQL archives and their checksums are in `third_party/postgresql/`
in the separate source package. `fido2/` also has the
upstream signature of the libfido2 archive and its release signing key; the signed
archives themselves are in the third-party source package.
