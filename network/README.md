# Network helper

A small Go program started by Nito when **Settings > Network** routes connections
through a SOCKS5 proxy. It resolves host names at the proxy (no local DNS leak) and
talks to Nito over a private local channel (a Unix socket with mode 0600, or a
named pipe with a restricted security descriptor on Windows), protected with
pinned TLS 1.3 using ML-DSA-87 and P-384/ML-KEM-1024 hybrid key exchange. Nito starts the helper only after checking that
it is the exact binary built with that Nito version.

```sh
go vet ./... && go build ./...
```

Release builds use `CGO_ENABLED=0 -trimpath` with the vendored modules from the
third-party source package.
