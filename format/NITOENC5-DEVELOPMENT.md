# NITOENC5 integration

Read this guide before integrating NITOENC5 with an application feature.
FILE-FORMAT.txt defines the frozen bytes and cryptographic rules. This guide
explains code ownership and API use; it does not change that specification.

## Entry points

Use the feature's existing API when one is available. These APIs retain its
validation, revision checks, permissions and publication rules.

| Operation | Application API |
| --- | --- |
| Local Nito data and automatic backups | `ProfileDatabase` and `ProfileStore` |
| Portable Dashboard export/import | `ProfileBackup::exportFile` and `decodeFile` |
| SSH `.nito` export/import | `SshKeyTransfer::exportNito` and `readNito` |
| HTTPS `.nito` export/import | `CertificateStore::exportBytes` with `Format::Nito`, and `importBytes` |
| Trusted contacts `.nito` export/import | `GpgStore::exportContacts` and `importContacts` |
| Editor recovery | `CodeRecovery` and `CodeRecoveryCodec` |

Do not reproduce these flows in a dialog or call the low-level writer to
bypass an owning API. Raw OpenPGP and OpenSSH transfers retain their own
formats; a filename suffix does not establish an authenticated archive type.

## Modules

| Interface | Responsibility |
| --- | --- |
| `format_archive.h` | Qt record containers, recovery reports, in-memory archive creation and archive/source reading |
| `format_snapshot.h` | Conversion between application models and records; individual and inventory validation |
| `archive_crypto_process.h` | Supervised helper execution, streaming, cancellation, source identity checks and checked recovery-copy export |
| `file_format5.h` | Core format types, reader, writer and public-header inspection |
| `format_io.h` | Borrowed memory/file adapters for the core source and target callbacks |
| `format_private.h` | Internal layout, key separation and bounded damaged-media reading; not an application entry point |

The Qt archive and model-codec functions share the `FormatSnapshot` namespace.
Include `format_archive.h` when only records and archive operations are needed.
Include `format_snapshot.h` when converting profiles, keys, certificates or
settings. The latter includes the former, so existing codec callers retain the
same interface. Application-specific record limits and validation stay with
the codecs; the archive implementation applies those existing limits.
The Qt archive functions handle password-mode archives. Local Vault-mode files
remain owned by `ProfileDatabase` through the existing helper interfaces.
`encryptArchive` assembles a small archive in memory under `FileFormat5::SmallFile`.
Use the owning streaming workflow for large portable backups.

The core implementation is divided by responsibility:

| Source | Responsibility |
| --- | --- |
| `file_format5.cpp` | Supported purposes, allowed combinations, text/password validation, inspection and vault-header authentication |
| `format_crypto.cpp` | Cryptographic primitives and secret-memory handling |
| `format_header.cpp` | Descriptor, layout, headers, bootstrap recovery and authenticated root handling |
| `format_rs.cpp` | Reed-Solomon calculations |
| `format_bootstrap.cpp` | Unlock-method metadata encoding and validation |
| `format_reader.cpp` | Authentication, duplicate merging, bounded repair, record scanning and verified record reads |
| `format_writer.cpp` | Record encoding, encryption, duplicate placement, parity and write verification |

Ordinary application operations use `ArchiveCryptoProcess` through their
owning API. Direct core calls belong in the helper, core tests and existing
specialized operations. Keep helper isolation and the retained Vault operation
context; moving work to a worker must preserve that context.

## Results and trust

`FileFormat5::inspect` reads public information. A successful inspection does
not authenticate a file's purpose or authorize importing its contents.
Authenticate and check the expected purpose before using decoded records.

`FormatSnapshot::readArchive` and `readSource` check the password-mode archive's
authenticated purpose. Their successful return can still describe a partial
recovery. Check `Report::health`, `inventoryIncomplete`, `truncated` and each
record's `health`, then apply the owning feature's existing policy.

HTTPS and SSH key imports require a complete healthy or repaired result.
Dashboard backup import can offer explicitly selected authenticated readable
items from a damaged archive. A contact import that requests recovery details
can also return readable items for review. Do not turn that distinction into a
generic acceptance of partial keys or certificates.

The Qt facade replaces its record and report outputs only after a successful
read and purpose check. On failure, existing caller outputs are retained.
Never use those outputs as the result of a failed operation.

An archive purpose is the authenticated type, not its filename. Never infer
trust, a destination, a command or a filesystem path from an untrusted name.
No new purpose, record type, reader fallback or format migration is implicit.

## Streams and lifetimes

`FileFormat5::Source::read` must fill the requested range and return `true`
only when that entire range was read. The core can salvage readable sectors
after a failed read within its shared retry budget. Preserve readable bytes
and the existing cancellation checks; do not make damaged reads all-or-nothing.
An empty range at or before the source end is valid; a range beyond it is not.

`Source::unchanged` verifies that a selected source still represents the same
file. Preserve identity, size and timestamp checks for file-backed sources.
Do not substitute a new file at the same path during an operation.

`FormatIo::source(View)` borrows its memory. `FormatIo::source(QFile&)` and
`target(QFile&)` borrow the open file. Keep those objects alive and unchanged
until the operation finishes. `FormatSnapshot::sources` instead retains a
copy of each record's byte array for its callbacks.
`ArchiveCrypto::encrypt` and `decrypt` accept input or password views into the
output buffer. They retain that allocation until the call finishes and wipe
it when it is no longer needed.
Targets must support reading as well as writing; the core reads back and
verifies the completed output before creation succeeds.

`ArchiveCryptoProcess::RecordConsumer` receives data chunks followed by an
empty chunk that marks a record's end. Returning `false` rejects the operation.
Treat callback data as tentative until the complete read succeeds; a later
validation, cancellation or identity check can still fail. Do not publish
chunks directly to user-visible files.

Core `View`, `Mutable`, `Credential::secret` and helper `QByteArrayView` values
borrow storage. Keep their backing storage alive for the complete operation.
Use the existing secret-memory containers and clearing functions. Never send
passwords in arguments or environment variables or retain them in diagnostics.

## Recovery and publication

Recovery information lives inside the NITOENC5 file. Reading can reconstruct
authenticated bytes from duplicate copies and parity. `Reader`, `readArchive`
and `readSource` do not rewrite the source file.

Publishing a recovered local file, a backup or a selected recovery copy belongs
to the owning storage workflow. Preserve its current confirmations, identity
checks, private staging, atomic publication and preservation of damaged data.
The archive facade must not change storage destinations, buffering, timers or
automatic replacement behavior.

`encryptArchive` verifies the completed in-memory archive before returning it.
For files, use the owning workflow and `ExportDestination` with its checked
publication callbacks. Do not replace verified atomic publication with a raw
file write. Cancellation, failed writes and partial outputs must retain their
existing cleanup and preservation behavior.

## Security review notes

A review of the version-5 design found no weakness that justifies a new
format version. Record the reasoning here so a later session does not
"improve" a part that is already sound:

- Every file has a fresh 32-byte salt and file ID, so every file has its own
  HKDF keys. A block nonce is the random base nonce XOR the block index and
  each index is encrypted once, so AES-GCM nonce reuse cannot occur.
- Block AAD binds index, block count, length, last-block flag, root hash, file
  ID and revision. Blocks cannot be reordered, dropped, truncated or moved
  between files or revisions.
- The header HMAC is checked before any GCM block and commits to the key.
  That closes the multi-key ciphertext attacks plain AES-GCM allows.
- Argon2id parameters are fixed and other values are refused, so a file
  cannot ask the reader for a weaker derivation.
- Public parity and bootstrap checksums only locate damage. Validity always
  comes from the header HMAC, GCM tags, record HMAC and data hash.

Known, accepted limits: the public header shows purpose, key mode, size and
creator version; file size reveals data size; there is no rollback anchor by
decision. Raising Argon2 memory or hiding those header fields would need a new
format version, new golden fixtures and the user's approval, and neither
closes a practical attack today.

## Changes and checks

Password bounds are part of the format rules: at least one Unicode scalar and
at most 1024 UTF-8 bytes, with no further minimum length (r361).
Keep FILE-FORMAT.txt, all version-5 golden fixtures, cryptographic constants,
labels, key derivation, record schemas and recovery thresholds unchanged.
Refactoring must preserve byte-identical fixed-randomness output and must not
reduce the recoverable results of damaged inputs.

| Check | Coverage |
| --- | --- |
| `make test-format-reference` | Specification/fixture integrity and the independent reference implementation |
| `make test-format-v5` | Core, golden bytes, malformed input, adapters, streaming, storage and recovery integration |
| `make test-format-spread` | Recorded recovery thresholds under distributed damage |
| `record_adapter_tests` | Qt facade contracts, source lifetime, healthy/repaired reads, purpose/password rejection, cancellation and source changes |
| `make test-import-security test-portable-import` | Import selection, trust boundaries and portable preferences |
| `make test-file-processes` | Helpers and file-operation protocols when those change |

Run buffer and Notes regressions before full UI checks when an integration
touches their capture, import, backup or Exit paths. Keep Linux and Windows
default test registrations current and report unavailable native platform
checks. Long-running large-file tests retain their separate release checks.
Do not add timing claims without the required storage measurements.
