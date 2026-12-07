# SSH keys and host keys

Published for review; these files use headers of the closed application.

| File | What it does |
| --- | --- |
| `ssh_key_format.h/.cpp` | The OpenSSH key encoding: algorithms, public key blobs and what Nito supports |
| `ssh_key_validation.h/.cpp` | Checks that a private key is well formed and belongs to its public key, with or without a passphrase |
| `keygen_primitives.c`, `keygen_compat/` | Glue of the built-in key generator to OpenSSL and the OpenSSH files in `third_party/openssh` |
| `server_key_model.h/.cpp` | Manage server > SSH Key: parses and rewrites `authorized_keys` and plans every change so a working login is kept |
| `trusted_servers.h/.cpp` | Host keys Nito trusts. ssh never reads your own `known_hosts`; each connection gets a private file with only the key of that server |
