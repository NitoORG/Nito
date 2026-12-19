# Security building blocks

Published for review; these files use headers of the closed application.

| File | What it does |
| --- | --- |
| `secure_memory.h` | Allocator and byte container for secrets: locked in memory where possible and erased on release |
| `qt_secret_memory.h` | Erases the buffer of a `QByteArray` or `QString` that held a secret |
| `secret_json.h` | Builds JSON that carries secrets without leaving copies in Qt containers |
| `process_sandbox.h` | Linux Landlock sandbox for helper processes that parse untrusted files: no writing, no starting programs, no TCP |
| `terminal_utils.h/.cpp` | Builds every ssh command line from one hardened base: no ssh config files, no agent, no agent or X11 forwarding, only Vault keys and only host keys from Trusted servers |
| `ssh_reuse_guard.h` | Accepts the confirmation questions of a shared ssh connection only for connections Nito itself authorised |
| `postgresql/host.h` | Validates forwarding targets and detects when the local SSH listener is ready or its port is busy |
