#include "archive_crypto.h"
#include "app_version.h"
#include "file_format5.h"
#include "format_io.h"
#include <algorithm>
#include <ctime>

namespace {
void clear(ArchiveCrypto::Bytes &value) { ArchiveCrypto::Bytes empty; empty.swap(value); }
FileFormat5::View view(std::string_view value) { return {reinterpret_cast<const unsigned char *>(value.data()),value.size()}; }
bool overlaps(FileFormat5::View input,const ArchiveCrypto::Bytes &output) {
    if (input.empty() || !output.capacity()) return false;
    const auto source=reinterpret_cast<std::uintptr_t>(input.data()), target=reinterpret_cast<std::uintptr_t>(output.data());
    return source>=target ? source-target<output.capacity() : target-source<input.size();
}
ArchiveCrypto::Bytes preserveInput(ArchiveCrypto::Bytes &output,FileFormat5::View input,FileFormat5::View password) {
    ArchiveCrypto::Bytes retained;
    if (overlaps(input,output) || overlaps(password,output)) retained.swap(output);
    else clear(output);
    return retained;
}
FileFormat5::RecordType recordType(ArchiveCrypto::Purpose purpose) {
    switch (purpose) {
    case ArchiveCrypto::Purpose::Backup: return FileFormat5::RecordType::Profiles;
    case ArchiveCrypto::Purpose::SshKey: return FileFormat5::RecordType::SshKey;
    case ArchiveCrypto::Purpose::Https: return FileFormat5::RecordType::Certificate;
    case ArchiveCrypto::Purpose::TrustedContacts: return FileFormat5::RecordType::Contacts;
    case ArchiveCrypto::Purpose::StoredKey:
    case ArchiveCrypto::Purpose::Network:
    case ArchiveCrypto::Purpose::ProfileDatabase: return FileFormat5::RecordType::Secret;
    }
    return FileFormat5::RecordType::Secret;
}
const char *message(FileFormat5::Error error) {
    switch (error) {
    case FileFormat5::Error::WrongPassword: return "Incorrect password.";
    case FileFormat5::Error::UnsupportedVersion: return "This file needs a newer version of Nito.";
    case FileFormat5::Error::Canceled: return "Key transfer canceled.";
    case FileFormat5::Error::Limit: return "File is unreadable or too large.";
    default: return "Invalid or unsupported Nito file.";
    }
}
}

bool ArchiveCrypto::isEncrypted(std::span<const unsigned char> bytes) {
    constexpr std::string_view magic="NITOENC5";
    return bytes.size()>=magic.size() && std::equal(magic.begin(),magic.end(),bytes.begin());
}
std::optional<ArchiveCrypto::Purpose> ArchiveCrypto::purpose(std::span<const unsigned char> bytes) {
    FileFormat5::PublicInfo info; FileFormat5::Error error;
    if (!FileFormat5::inspect(FormatIo::source(bytes),info,error)) return {};
    switch (info.purpose) {
    case FileFormat5::Purpose::Backup: return Purpose::Backup;
    case FileFormat5::Purpose::SshKey: return Purpose::SshKey;
    case FileFormat5::Purpose::Certificate: return Purpose::Https;
    case FileFormat5::Purpose::StoredKey: return Purpose::StoredKey;
    case FileFormat5::Purpose::Network: return Purpose::Network;
    case FileFormat5::Purpose::WrappedKey: return Purpose::ProfileDatabase;
    case FileFormat5::Purpose::Contacts: return Purpose::TrustedContacts;
    default: return {};
    }
}
std::string ArchiveCrypto::creatorVersion(std::span<const unsigned char> bytes) {
    FileFormat5::PublicInfo info; FileFormat5::Error error;
    return FileFormat5::inspect(FormatIo::source(bytes),info,error) ? info.creator : std::string();
}
bool ArchiveCrypto::validExportPassword(std::string_view password) { return FileFormat5::validPassword(view(password)); }

bool ArchiveCrypto::encrypt(std::span<const unsigned char> plaintext,std::string_view password,Bytes &result,std::string &error,Purpose purpose) try {
    const auto retained=preserveInput(result,plaintext,view(password)); error.clear();
    if (!validExportPassword(password)) { error="Use a non-empty password of at most 1024 UTF-8 bytes."; return false; }
    if (plaintext.size()>MaxPayloadSize) { error="The export exceeds 16 MiB."; return false; }
    FileFormat5::Metadata metadata;
    metadata.purpose=static_cast<FileFormat5::Purpose>(purpose); metadata.creator=NitoVersion;
    metadata.created=std::uint64_t(std::time(nullptr));
    if (!FormatCrypto::random(metadata.revision)) { error="Could not generate secure random values."; return false; }
    FileFormat5::RecordSource record{recordType(purpose),"payload",{},FormatIo::source(plaintext)};
    FileFormat5::Target target;
    target.read=[&](std::uint64_t offset,FileFormat5::Mutable bytes) { if (offset>result.size() || bytes.size()>result.size()-offset) return false; std::copy_n(result.data()+offset,bytes.size(),bytes.data()); return true; };
    target.write=[&](std::uint64_t offset,FileFormat5::View bytes) { if (offset>FileFormat5::SmallFile || bytes.size()>FileFormat5::SmallFile-offset) return false; if (offset+bytes.size()>result.size()) result.resize(offset+bytes.size()); std::copy(bytes.begin(),bytes.end(),result.begin()+offset); return true; };
    target.resize=[&](std::uint64_t size) { if (size>FileFormat5::SmallFile) return false; result.resize(size); return true; }; target.flush=[] { return true; };
    FileFormat5::Report report;
    if (!FileFormat5::create({record},metadata,{FileFormat5::Mode::Password,view(password)},target,report)) { clear(result); error=message(report.error); return false; }
    return true;
} catch (const std::exception &failure) { clear(result); error=failure.what(); return false; }

bool ArchiveCrypto::decrypt(std::span<const unsigned char> archive,std::string_view password,Bytes &result,std::string &error) try {
    const auto retained=preserveInput(result,archive,view(password)); error.clear();
    if (archive.size()>FileFormat5::SmallFile) { error="File is unreadable or too large."; return false; }
    FileFormat5::Reader reader(FormatIo::source(archive));
    if (!reader.open({FileFormat5::Mode::Password,view(password)})) { error=message(reader.report().error); return false; }
    const auto &report=reader.report();
    if ((report.health!=FileFormat5::Health::Healthy && report.health!=FileFormat5::Health::Repaired) || report.inventoryIncomplete
        || report.records.size()!=1 || report.records[0].dataSize>MaxPayloadSize || report.records[0].health!=FileFormat5::RecordHealth::Authenticated) {
        error="This file is damaged. Nothing was imported."; return false;
    }
    const bool success=reader.readRecord(0,[&](FileFormat5::View bytes) { if (bytes.size()>MaxPayloadSize-result.size()) return false; result.insert(result.end(),bytes.begin(),bytes.end()); return true; });
    if (!success || result.size()!=report.records[0].dataSize) { clear(result); error="This file is damaged. Nothing was imported."; return false; }
    return true;
} catch (const std::exception &failure) { clear(result); error=failure.what(); return false; }
