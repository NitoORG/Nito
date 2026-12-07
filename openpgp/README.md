# OpenPGP backend

The Rust library behind the Dashboard **Sign / Verify / Encrypt** panel and
Vault > OpenPGP. It is built on [rpgp](https://github.com/rpgp/rpgp) (`pgp` 0.21)
and is called from Nito through one C function with streamed file data.

- OpenPGP v6 (RFC 9580) keys: ML-DSA-87+Ed448, ML-DSA-65+Ed25519,
  SLH-DSA-SHAKE-256s, Ed448 or Ed25519; encryption with ML-KEM-1024+X448,
  ML-KEM-768+X25519, X448 or X25519.
- Messages: AES-256-GCM (SEIPDv2). Private keys: Argon2id and AES-256-GCM.
- Secrets are erased from memory (`zeroize`).

`patches/` holds every change Nito makes to its dependencies:

- `ml-dsa/` contains the ml-dsa 0.0.4 crate with the fix for RUSTSEC-2025-0144
  (CVE-2026-22705), backported from upstream commit 035d9eef. See `PATCHES.json`.
- `NITO-SECRET-MEMORY.patch` and `NITO-MODERN-SECRET-MEMORY.patch` erase secret
  key material on drop in `pgp`, `ml-dsa` and `slh-dsa`.

```sh
cargo check --locked
```

To run the backend tests, make the upstream sample files available at
`../third_party/openpgp/vendor/pgp-0.21.0/tests/pqc/` relative to this folder,
then run `cargo test --locked --lib`. The public checkout alone omits these samples.

Nito's release build uses `--locked --offline` with the vendored, patched sources
from the third-party source package (`third_party/openpgp/vendor`).
