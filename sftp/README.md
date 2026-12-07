# SFTP client

Nito's own SFTP version 3 client, used by Files and the Editor. It runs over
`ssh -s sftp` with the hardened ssh command line from `security/terminal_utils`.
Published for review; it uses headers of the closed application.

| File | What it does |
| --- | --- |
| `sftp_client.h/.cpp` | Packet encoding and parsing with strict length checks, pipelined transfers, resumable uploads, and replacing a remote file through a temporary name so a file is never left half-written |
| `file_checksum.h/.cpp` | SHA3-256 of a local file, used to check transfers |
