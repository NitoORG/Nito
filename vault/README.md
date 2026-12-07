# Vault

Published for review; these files use headers of the closed application.

| File | What it does |
| --- | --- |
| `vault_password_generator.h/.cpp` | Random passwords from the chosen character sets, with OpenSSL's random generator |
| `vault_password_csv.h/.cpp` | Reading and writing password lists as CSV, with limits on size and fields |
| `archive_crypto.h/.cpp` | Small encrypted `.nito` archives with a purpose tag (backup, SSH key, HTTPS, OpenPGP key ...), built on `format/` |
| `gpg_encrypted_frame.h` | Reads the frame of a file encrypted by Nito without loading the whole file |
