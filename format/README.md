# The NITOENC5 encrypted file format

Used for `nito.data`, automatic backups and several `.nito` exports, including SSH
keys, certificates and trusted contacts. Password exports use archive version 6
in the public implementation. The frozen v5 fixtures do not cover that export.

- `FILE-FORMAT.txt` specifies the frozen byte layout of format version 5
  (written in Dutch, with exact byte tables). Argon2id, HKDF, HMAC-SHA-256,
  AES-256-GCM, SHA3-256; duplicated encrypted blocks and Reed-Solomon parity so a
  damaged file can be repaired.
- `NITOENC5-DEVELOPMENT.md` explains how the application uses the format.
- `src/` contains Nito's core reader and writer (C++20, Qt Core, OpenSSL).
  The [public reader tests](../research-tests/README.md) build the reader separately.
- `tests/reference_format5.py` is an **independent** encoder written from the
  specification only. It must reproduce the frozen test files in
  `tests/golden/v5` byte for byte, including the damaged copies used for repair
  tests. The password of the test files is `Nito-golden-password`.
- `RELEASE-ID.json` records SHA-256 hashes for the specification and the test inventory.

From the repository root, run these checks separately. The [verification guide](../research-tests/README.md)
lists the compiler requirements for recovery and the Python package for the encoder.

```sh
python3 verify.py --recovery
python3 format/tests/reference_format5.py --require-cryptography
```
