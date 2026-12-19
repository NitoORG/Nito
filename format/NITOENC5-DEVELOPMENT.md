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
and the existing cancellation checks. Preserve partial recovery where possible.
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

## What the public tests cover

The public header exposes the purpose, key mode, size and creator version.
Use the authenticated record inventory when deciding which data is available.
Checksums used to locate damage do not replace authentication. The format does
not detect rollback to an older valid file.

The low-level `validPassword` function accepts at least one Unicode scalar
and at most 1,024 UTF-8 bytes. These bounds describe the reader's input.
Use a strong, unique passphrase for real data.

Run commands from the public repository root.

| Command | Coverage |
| --- | --- |
| `python3 verify.py` | Public source inventory, helper syntax, specification and fixture hashes |
| `python3 format/tests/reference_format5.py --require-cryptography` | Independent reproduction of the published files |
| `python3 verify.py --recovery` | Intact and damaged backups, wrong-password rejection and distributed damage |

See the [verification guide](../research-tests/README.md) for requirements and limits.
The desktop integration functions described above are provided as context.
The public tests build only the standalone format code.
