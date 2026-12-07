#pragma once
#include "file_format5.h"
#include "format_rs.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <chrono>
#include <thread>
#include <set>
#include <utility>

namespace FileFormat5::Detail {
struct Failure { Error error; };
inline void require(bool value, Error error = Error::Invalid) { if (!value) throw Failure{error}; }
inline void check(const Control &control) {
    for (;;) {
        if (control.canceled && control.canceled()) throw Failure{Error::Canceled};
        if (!control.paused || !control.paused()) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}
inline void progress(const Control &control, Stage stage, std::uint64_t done, std::uint64_t total) {
    check(control); if (control.progress) control.progress(stage, done, total);
}
inline std::uint64_t number(View bytes, std::size_t offset, std::size_t count) {
    require(count <= 8 && offset <= bytes.size() && count <= bytes.size() - offset);
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < count; ++i) value = (value << 8) | bytes[offset + i];
    return value;
}
inline void put(Mutable bytes, std::size_t offset, std::uint64_t value, std::size_t count) {
    require(count <= 8 && offset <= bytes.size() && count <= bytes.size() - offset);
    for (std::size_t i = 0; i < count; ++i) { bytes[offset + count - 1 - i] = Byte(value); value >>= 8; }
    require(value == 0, Error::Limit);
}
inline void append(Bytes &bytes, View value) { bytes.insert(bytes.end(), value.begin(), value.end()); }
inline void appendNumber(Bytes &bytes, std::uint64_t value, std::size_t count) {
    const auto offset = bytes.size(); bytes.resize(offset + count); put(bytes, offset, value, count);
}
inline View view(std::string_view text) { return {reinterpret_cast<const Byte *>(text.data()), text.size()}; }
template<std::size_t N> Bytes domain(const char (&value)[N]) {
    return Bytes(reinterpret_cast<const Byte *>(value), reinterpret_cast<const Byte *>(value) + N);
}
inline bool zero(View bytes) { return std::none_of(bytes.begin(), bytes.end(), [](Byte value) { return value != 0; }); }
inline bool read(const Source &source, std::uint64_t offset, Mutable bytes) {
    return source.read && offset <= source.size && bytes.size() <= source.size - offset && source.read(offset, bytes);
}
enum class ReadResult { Missing, Partial, Complete };
struct RecoveryReader {
    explicit RecoveryReader(const Source &value) : source(value) {}
    const Source &source;
    static constexpr std::uint32_t RetryLimit = 256;
    std::uint32_t attempts = 0;
    std::set<std::uint64_t> unavailable;
    std::vector<std::pair<std::uint64_t,std::uint64_t>> failed;
    bool partial = false;

    ReadResult read(std::uint64_t offset, Mutable bytes, const Control &control) {
        check(control);
        if (bytes.empty()) return offset <= source.size ? ReadResult::Complete : ReadResult::Missing;
        const auto first = offset / 4096 * 4096;
        const auto known = unavailable.lower_bound(first);
        const bool bounded = offset <= source.size && bytes.size() <= source.size - offset;
        const bool damaged = (known != unavailable.end() && (*known <= offset || *known-offset < bytes.size()))
            || std::any_of(failed.begin(),failed.end(),[&](const auto &range) {
                return offset <= range.first ? range.first-offset < bytes.size() : offset-range.first < range.second;
            });
        if (source.read && bounded && !damaged) {
            const bool complete = source.read(offset,bytes);
            check(control);
            if (complete) return ReadResult::Complete;
            if (failed.size() < RetryLimit) failed.emplace_back(offset,bytes.size());
            else {
                auto &range = failed.back();
                const auto begin = std::min(range.first,offset), end = std::max(range.first+range.second,offset+bytes.size());
                range = {begin,end-begin};
            }
        }
        partial = true;
        std::fill(bytes.begin(),bytes.end(),0);
        if (!source.read || offset >= source.size || bytes.empty()) return ReadResult::Missing;
        const auto length = std::min<std::uint64_t>(bytes.size(),source.size-offset);
        std::array<Byte,4096> sector{};
        bool available = false;
        for (std::uint64_t covered = 0; covered < length;) {
            check(control);
            const auto position = offset+covered, begin = position-position%4096;
            const auto count = std::size_t(std::min<std::uint64_t>(4096,source.size-begin));
            const auto used = std::size_t(std::min<std::uint64_t>(length-covered,count-(position-begin)));
            if (!unavailable.contains(begin)) {
                if (attempts >= RetryLimit) break;
                ++attempts;
                const bool complete = source.read(begin,Mutable(sector).first(count));
                check(control);
                if (complete) {
                    std::copy_n(sector.begin()+std::size_t(position-begin),used,bytes.begin()+std::size_t(covered));
                    available = true;
                } else unavailable.insert(begin);
            }
            covered += used;
        }
        return available ? ReadResult::Partial : ReadResult::Missing;
    }
};
inline void unchanged(const Source &source) { require(!source.unchanged || source.unchanged(), Error::Changed); }
inline bool large(Purpose purpose) { return purpose == Purpose::Backup || purpose == Purpose::LocalData; }
inline std::uint64_t maxDecoded(Purpose purpose) { return large(purpose) ? MaximumDecoded : SmallDecoded; }
inline std::uint64_t maxData(Purpose purpose) { return large(purpose) ? MaximumData : SmallData; }
inline std::uint64_t maxFile(Purpose purpose) { return large(purpose) ? MaximumFile : SmallFile; }
struct Block {
    std::uint64_t first = 0, second = 0;
    std::uint32_t plain = 0;
};
struct Stripe {
    std::uint32_t data = 0, parity = 0, width = 0;
    std::array<std::uint64_t, 8> positions{};
};
struct Layout {
    std::uint64_t decoded = 0, bootstrapBytes = 0, bootstrapEncoded = 0, fileSize = 0, firstSize = 0, secondSize = 0;
    std::array<std::uint64_t, 3> roots{};
    std::vector<Block> blocks;
    std::vector<Stripe> stripes;
};
struct KeySet {
    SecureMemory::LockedBytes bytes;
    KeySet() : bytes(192) {}
    View header() const { return View(bytes).subspan(0,32); }
    View block() const { return View(bytes).subspan(32,32); }
    View parity() const { return View(bytes).subspan(64,32); }
    View record() const { return View(bytes).subspan(96,32); }
    View manifest() const { return View(bytes).subspan(128,32); }
    View descriptor() const { return View(bytes).subspan(160,32); }
};
struct Root {
    Bytes descriptor;
    PublicInfo publicInfo;
    Layout layout;
    Metadata metadata;
    Digest rootHash{}, manifestMac{};
    std::array<std::uint64_t, 3> manifests{};
    std::uint64_t manifestSize = 0, dataSize = 0;
    std::uint32_t records = 0;
    bool headerAuthenticated = false;
};
struct RootCandidate {
    Root root;
    bool repaired = false;
    std::uint32_t copies = 0;
};
Layout layout(std::uint64_t decoded, std::uint32_t bootstrap, Purpose);
Root prepareRoot(const Metadata &, std::uint32_t records, std::uint64_t dataSize,
                 std::uint64_t manifestSize, std::uint64_t decoded);
bool publicRoot(View, Root &);
std::vector<RootCandidate> roots(RecoveryReader &, const Control &, bool scan, bool &newer);
bool keys(View master, const Root &, KeySet &);
bool unlock(Root &, const KeySet &);
void sealRoot(Root &, const KeySet &);
Bytes rootFrame(View descriptor);
Bytes encodeBootstrap(const Root &);
bool decodeBootstrap(RecoveryReader &, Root &, bool &repaired, const Control &);
Bytes blockAad(const Root &, std::uint32_t);
std::array<Byte, 12> blockNonce(const Root &, std::uint32_t);
Bytes parityContext(const Root &, std::uint32_t, std::uint32_t);
}
