#pragma once
#include "format_crypto.h"
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace FileFormat5 {
using Byte = FormatCrypto::Byte;
using Bytes = SecureMemory::Bytes;
using View = FormatCrypto::View;
using Mutable = FormatCrypto::Mutable;
using Digest = FormatCrypto::Digest;
inline constexpr std::uint16_t Version = 5;
inline constexpr std::uint32_t BlockSize = 65536, RootSize = 2048, DescriptorSize = 1024;
inline constexpr std::uint32_t MaximumRecords = 16384, MaximumBootstrap = 2097152;
inline constexpr std::uint64_t MaximumData = 524288000, MaximumDecoded = 655360000, MaximumFile = 2147483648ULL;
inline constexpr std::uint64_t SmallData = 16777216, SmallDecoded = 67108864, SmallFile = 201326592;
inline constexpr char Specification[] = "FILE-FORMAT.txt; AGENTS.md";
static_assert(Version == 5 && BlockSize == 65536 && RootSize == 2048 && DescriptorSize == 1024);
static_assert(MaximumData == 500ULL * 1024 * 1024 && MaximumDecoded / BlockSize == 10000);
static_assert(MaximumFile == 2ULL * 1024 * 1024 * 1024 && MaximumRecords == 16384);

enum class Purpose : Byte { Backup = 1, SshKey = 2, Certificate = 3, StoredKey = 4,
    Network = 6, WrappedKey = 7, Contacts = 8, LocalData = 9, EditorDraft = 10, Passwords = 11 };
inline constexpr std::uint16_t archiveVersion(Purpose purpose) { return purpose == Purpose::Passwords ? 6 : Version; }
enum class Mode : Byte { Password = 1, Vault = 2 };
enum class RecordType : std::uint16_t { Profiles = 1, Settings = 2, SshKey = 3, Certificate = 4,
    GpgKey = 5, Contacts = 6, History = 7, TrustedServer = 8, Application = 9, EditorDraft = 10, Secret = 11, Script = 12 };
enum class Stage { Preparing, Encrypting, Reading, Checking, Repairing, Validating };
enum class Error { None, Invalid, UnsupportedVersion, WrongPassword, HeaderDamaged, Unreadable,
    Incomplete, Limit, Changed, Io, Crypto, Canceled, InvalidRecord };
enum class Health { Unchecked, Healthy, Repaired, Partial, Unreadable };
enum class RecordHealth { Authenticated, Damaged, Invalid };
using Read = std::function<bool(std::uint64_t offset, Mutable destination)>;
using Write = std::function<bool(std::uint64_t offset, View data)>;
using Consume = std::function<bool(View data)>;
struct Source {
    std::uint64_t size = 0;
    Read read;
    std::function<bool()> unchanged;
};
struct Target {
    Read read;
    Write write;
    std::function<bool(std::uint64_t size)> resize;
    std::function<bool()> flush;
};
struct Control {
    std::function<bool()> canceled;
    std::function<void(Stage stage, std::uint64_t completed, std::uint64_t total)> progress;
    std::function<bool()> paused;
};
struct Metadata {
    Purpose purpose = Purpose::Backup;
    Mode mode = Mode::Password;
    std::string creator;
    std::uint64_t created = 0;
    Digest vault{}, revision{};
    Bytes bootstrap;
};
struct Credential {
    Mode mode = Mode::Password;
    View secret;
};
struct RecordSource {
    RecordType type = RecordType::Profiles;
    std::string id, name;
    Source data;
};
struct Record {
    RecordType type = RecordType::Profiles;
    std::string id, name;
    std::uint64_t offset = 0, length = 0, dataSize = 0;
    Digest revision{}, digest{};
    RecordHealth health = RecordHealth::Damaged;
    bool repaired = false;
};
struct PublicInfo {
    Purpose purpose = Purpose::Backup;
    Mode mode = Mode::Password;
    std::uint16_t version = Version;
    std::string creator;
    std::uint64_t fileSize = 0;
    Digest vault{};
    Bytes bootstrap, descriptor;
    bool repaired = false, truncated = false;
};
struct Report {
    Error error = Error::None;
    Health health = Health::Unchecked;
    PublicInfo publicInfo;
    Metadata metadata;
    std::vector<Record> records;
    std::uint64_t readable = 0, total = 0;
    std::uint32_t damagedBlocks = 0, repairedBlocks = 0, damagedCopies = 0, damagedParity = 0;
    bool inventoryIncomplete = false, truncated = false;
};

bool validPassword(View password);
bool validText(std::string_view text, bool empty = false);
bool known(Purpose purpose);
bool permitted(Purpose purpose, Mode mode, RecordType type);
bool inspect(const Source &source, PublicInfo &info, Error &error, const Control &control = {});
bool authenticate(const PublicInfo &info, View vaultKey, Metadata &metadata, Error &error);
bool create(const std::vector<RecordSource> &records, const Metadata &metadata, const Credential &credential,
            const Target &target, Report &report, const Control &control = {});
class Reader {
public:
    explicit Reader(Source source);
    ~Reader();
    Reader(const Reader &) = delete;
    Reader &operator=(const Reader &) = delete;
    Reader(Reader &&) noexcept;
    Reader &operator=(Reader &&) noexcept;
    bool open(const Credential &credential, const Control &control = {});
    const Report &report() const;
    bool readRecord(std::size_t index, const Consume &consume, const Control &control = {});
private:
    struct State;
    std::unique_ptr<State> m_state;
};
}
