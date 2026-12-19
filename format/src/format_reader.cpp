#include "format_private.h"
#include <optional>
#include <bit>
#include <list>
#include <map>
#include <limits>
#include <set>
#include <utility>

namespace FileFormat5 {
namespace {
using namespace Detail;
enum class Copy : Byte { Missing, First, Second, Combined, Reconstructed };
struct BlockState { Copy copy = Copy::Missing; bool repaired = false; std::uint64_t selection = 0; };
struct Shards { std::vector<Bytes> bytes; std::vector<Byte> available; };
Bytes manifestContext(const Root &root, View manifest) {
    auto context = domain("Nito/v5/manifest"); append(context, View(root.descriptor).subspan(132, 32));
    context.push_back(Byte(root.metadata.mode)); context.push_back(Byte(root.metadata.purpose)); append(context, manifest); return context;
}
bool digestEqual(View first, View second) { return first.size() == 32 && second.size() == 32 && FormatCrypto::equal(first, second); }
}
struct Reader::State {
    explicit State(Source value) : source(std::move(value)), input(source) {}
    Source source;
    RecoveryReader input;
    Report report;
    Root root;
    std::unique_ptr<KeySet> key;
    std::vector<BlockState> blocks;
    bool opened = false, damaged = false;
    std::uint32_t cachedStripe = std::numeric_limits<std::uint32_t>::max();
    Shards cached;
    struct CachedBlock { Bytes cipher; std::list<std::uint32_t>::iterator position; };
    std::map<std::uint32_t,CachedBlock> reconstructed;
    std::list<std::uint32_t> recent;
    std::size_t cacheBytes = 0;
    std::uint32_t mergeAttempts = 0;
    std::uint64_t mergeBytes = 0;
    static constexpr std::size_t CacheLimit = 32 * 1024 * 1024;
    static constexpr std::uint32_t BlockAttempts = 4096, FileAttempts = 16384;
    static constexpr std::uint64_t FileMergeBytes = 1024ULL * 1024 * 1024;
    Bytes lastPlain;
    std::uint32_t lastBlock = std::numeric_limits<std::uint32_t>::max();

    bool decrypt(std::uint32_t index, View cipher, Bytes &plain) {
        const auto nonce = blockNonce(root, index); const auto aad = blockAad(root, index);
        return FormatCrypto::decrypt(key->block(), nonce, aad, cipher, plain) && plain.size() == root.layout.blocks[index].plain;
    }
    bool dataCopy(std::uint32_t index, bool second, Bytes &cipher, const Control &control) {
        const auto &block = root.layout.blocks[index]; cipher.resize(block.plain + 16);
        if (input.read(second ? block.second : block.first,cipher,control) == ReadResult::Missing) return false;
        Bytes plain; return decrypt(index, cipher, plain);
    }
    void remember(std::uint32_t index, View cipher) {
        if (const auto found = reconstructed.find(index); found != reconstructed.end()) {
            recent.splice(recent.begin(),recent,found->second.position); return;
        }
        while (!recent.empty() && cacheBytes + cipher.size() > CacheLimit) {
            const auto found = reconstructed.find(recent.back());
            cacheBytes -= found->second.cipher.size(); reconstructed.erase(found); recent.pop_back();
        }
        if (cipher.size() > CacheLimit) return;
        recent.push_front(index);
        try { reconstructed.emplace(index,CachedBlock{Bytes(cipher.begin(),cipher.end()),recent.begin()}); }
        catch (...) { recent.pop_front(); throw; }
        cacheBytes += cipher.size();
    }
    std::vector<std::size_t> sectors(std::uint32_t index, View first, View second) const {
        const auto size = first.size();
        std::vector<std::size_t> boundaries{0,size};
        const auto &block = root.layout.blocks[index];
        for (const auto offset : {block.first,block.second})
            for (std::size_t position = 4096 - std::size_t(offset % 4096); position < size; position += 4096) boundaries.push_back(position);
        std::sort(boundaries.begin(),boundaries.end()); boundaries.erase(std::unique(boundaries.begin(),boundaries.end()),boundaries.end());
        auto refined = boundaries; unsigned runs = 0;
        for (std::size_t piece = 0; piece + 1 < boundaries.size(); ++piece) {
            const auto begin = boundaries[piece], end = boundaries[piece+1];
            if (zero(first.subspan(begin,end-begin)) || zero(second.subspan(begin,end-begin))) continue;
            for (auto position = begin; position < end;) {
                if (first[position] == second[position]) { ++position; continue; }
                if (++runs > 12) return boundaries;
                refined.push_back(position);
                do { ++position; } while (position < end && first[position] != second[position]);
                refined.push_back(position);
            }
        }
        std::sort(refined.begin(),refined.end()); refined.erase(std::unique(refined.begin(),refined.end()),refined.end());
        return refined;
    }
    bool combined(std::uint32_t index, View first, View second, Bytes &cipher, std::uint64_t &selection,
                  bool search, const Control &control) {
        const auto size = std::size_t(root.layout.blocks[index].plain) + 16;
        if (first.size() != size || second.size() != size) return false;
        const auto boundaries = sectors(index,first,second); std::vector<std::size_t> differing;
        cipher.assign(first.begin(),first.end());
        for (std::size_t piece = 0; piece + 1 < boundaries.size(); ++piece) {
            const auto begin = boundaries[piece], count = boundaries[piece+1] - begin;
            const auto one = first.subspan(begin,count), two = second.subspan(begin,count);
            if (search && !FormatCrypto::equal(one,two)) {
                differing.push_back(piece);
                if (zero(one) && !zero(two)) selection |= std::uint64_t(1) << piece;
            }
            if (selection & (std::uint64_t(1) << piece)) std::copy(two.begin(),two.end(),cipher.begin()+begin);
        }
        Bytes plain;
        if (!search) return decrypt(index,cipher,plain);
        const auto preferred = selection;
        const auto attempts = differing.size() <= 12 ? std::uint32_t(1) << differing.size() : 1U;
        for (std::uint32_t attempt = 0; attempt < std::min(attempts,BlockAttempts); ++attempt) {
            check(control);
            if (mergeAttempts >= FileAttempts || size > FileMergeBytes - mergeBytes) return false;
            if (attempt) {
                const auto changed = attempt ^ (attempt >> 1) ^ ((attempt-1) ^ ((attempt-1) >> 1));
                const auto bit = std::size_t(std::countr_zero(changed)), piece = differing[bit];
                selection ^= std::uint64_t(1) << piece;
                const auto begin = boundaries[piece], count = boundaries[piece+1] - begin;
                const auto chosen = (selection & (std::uint64_t(1) << piece)) ? second : first;
                std::copy_n(chosen.begin()+begin,count,cipher.begin()+begin);
            } else selection = preferred;
            ++mergeAttempts; mergeBytes += size;
            if (decrypt(index,cipher,plain)) return true;
        }
        return false;
    }
    bool validParity(std::uint32_t group, std::uint32_t index, View raw) {
        const auto &stripe = root.layout.stripes[group];
        if (raw.size() != stripe.width + 64) return false;
        const auto data = raw.first(stripe.width); auto checksumInput = parityContext(root, group, index); append(checksumInput, data);
        Digest checksum{}, mac{};
        require(FormatCrypto::sha3(checksumInput, checksum), Error::Crypto);
        if (!digestEqual(checksum, raw.subspan(stripe.width, 32))) return false;
        auto macInput = parityContext(root, group, index); append(macInput, checksum);
        require(FormatCrypto::hmac(key->parity(), macInput, mac), Error::Crypto);
        return digestEqual(mac, raw.last(32));
    }
    using Gaps = std::vector<std::uint32_t>;
    void fragments(std::uint32_t index, std::uint32_t slot, View first, View second, Mutable candidate, Gaps &gaps) const {
        static_assert(FormatRs::MaximumData <= 32);
        const auto boundaries = sectors(index,first,second);
        for (std::size_t piece = 1; piece < boundaries.size(); ++piece) {
            const auto start = boundaries[piece-1], length = boundaries[piece] - start;
            const auto one = first.subspan(start,length), two = second.subspan(start,length);
            const bool lostFirst = zero(one), lostSecond = zero(two);
            if ((lostFirst && lostSecond) || (!lostFirst && !lostSecond && !FormatCrypto::equal(one,two))) {
                if (gaps.empty()) gaps.resize(candidate.size());
                for (auto k = start; k < start+length; ++k) gaps[k] |= std::uint32_t(1) << slot;
                continue;
            }
            const auto bytes = lostFirst ? two : one;
            std::copy(bytes.begin(),bytes.end(),candidate.begin()+start);
        }
    }
    bool recoverRanges(const FormatRs::Code &code, Shards &shards, const Gaps &gaps, const Control &control) const {
        auto available = shards.available;
        const auto parity = std::count(available.begin()+code.data(),available.end(),1);
        if (!parity || gaps.empty()) return false;
        bool repaired = false;
        std::vector<Mutable> slices(shards.bytes.size());
        for (std::size_t start = 0; start < gaps.size();) {
            check(control);
            const auto mask = gaps[start];
            auto end = start+1;
            while (end < gaps.size() && gaps[end] == mask) ++end;
            if (mask && std::popcount(mask) <= parity) {
                for (std::size_t j = 0; j < code.data(); ++j) available[j] = !(mask & (std::uint32_t(1) << j));
                for (std::size_t j = 0; j < slices.size(); ++j) slices[j] = Mutable(shards.bytes[j]).subspan(start,end-start);
                require(code.recover(slices,available,[&] { check(control); return false; }),Error::Crypto);
                repaired = true;
            }
            start = end;
        }
        return repaired;
    }
    Shards stripe(std::uint32_t group, bool assess, const Control &control) {
        check(control); const auto &description = root.layout.stripes[group]; const auto count = description.data + description.parity;
        const auto groups = std::uint32_t(root.layout.stripes.size());
        Gaps gaps;
        Shards result; result.bytes.assign(count, Bytes(description.width, 0)); result.available.assign(count, 0);
        for (std::uint32_t j = 0; j < description.data; ++j) {
            check(control); const auto index = group + j * groups; Bytes first, second;
            const bool one = dataCopy(index, false, first,control), two = dataCopy(index, true, second,control);
            if (one && two) require(FormatCrypto::equal(first, second), Error::Invalid);
            Bytes merged; std::uint64_t selection = assess ? 0 : blocks[index].selection;
            const bool joined = !one && !two && (assess || blocks[index].copy == Copy::Combined)
                && combined(index,first,second,merged,selection,assess,control);
            if (one || two || joined) {
                const auto &chosen = one ? first : two ? second : merged; std::copy(chosen.begin(), chosen.end(), result.bytes[j].begin()); result.available[j] = 1;
                if (joined) remember(index,chosen);
            } else fragments(index,j,first,second,result.bytes[j],gaps);
            if (assess) {
                blocks[index].copy = one ? Copy::First : two ? Copy::Second : joined ? Copy::Combined : Copy::Missing;
                blocks[index].selection = selection;
                blocks[index].repaired = !one;
                if (!one || !two) { damaged = true; ++report.damagedBlocks; report.damagedCopies += std::uint32_t(!one) + std::uint32_t(!two); }
            }
        }
        const auto missing = std::count(result.available.begin(),result.available.begin()+description.data,0);
        const bool rebuildParity = !gaps.empty() && missing <= description.parity;
        std::vector<Bytes> damagedRows;
        for (std::uint32_t j = 0; j < description.parity; ++j) {
            check(control);
            Bytes raw(description.width + 64);
            const auto read = input.read(description.positions[j],raw,control);
            if (read != ReadResult::Missing && validParity(group,j,raw)) {
                std::copy_n(raw.begin(),description.width,result.bytes[description.data+j].begin());
                result.available[description.data+j] = 1;
            } else {
                if (rebuildParity && read != ReadResult::Missing) {
                    if (damagedRows.empty()) damagedRows.resize(description.parity);
                    damagedRows[j] = std::move(raw);
                }
                if (assess) { damaged = true; ++report.damagedParity; }
            }
        }
        const FormatRs::Code code(description.data, description.parity);
        const auto cancellation = [&] { check(control); return false; };
        const auto encode = [&] {
            std::vector<Bytes> parity(description.parity,Bytes(description.width));
            std::vector<View> data;
            std::vector<Mutable> output;
            for (std::uint32_t j = 0; j < description.data; ++j) data.emplace_back(result.bytes[j]);
            for (auto &value : parity) output.emplace_back(value);
            require(code.encode(data,output,cancellation),Error::Crypto);
            return parity;
        };
        if (!damagedRows.empty() && missing > std::count(result.available.begin()+description.data,result.available.end(),1)) {
            const auto candidates = encode();
            for (std::uint32_t j = 0; j < description.parity; ++j) {
                auto &raw = damagedRows[j];
                if (raw.empty()) continue;
                check(control);
                for (std::size_t k = 0; k < gaps.size(); ++k) if (!gaps[k]) raw[k] = candidates[j][k];
                if (!validParity(group,j,raw)) continue;
                std::copy_n(raw.begin(),description.width,result.bytes[description.data+j].begin());
                result.available[description.data+j] = 1;
            }
        }
        std::vector<Mutable> views;
        for (auto &value : result.bytes) views.emplace_back(value);
        if (missing && (code.recover(views,result.available,cancellation) || recoverRanges(code,result,gaps,control))) {
            for (std::uint32_t j = 0; j < description.data; ++j) if (!result.available[j]) {
                check(control); const auto index = group + j * groups; const auto length = root.layout.blocks[index].plain + 16;
                Bytes plain;
                if (zero(View(result.bytes[j]).subspan(length)) && decrypt(index, View(result.bytes[j]).first(length), plain)) {
                    result.available[j] = 1; remember(index,View(result.bytes[j]).first(length));
                    if (assess) { blocks[index].copy = Copy::Reconstructed; blocks[index].repaired = true; }
                }
            }
        }
        bool complete = true; for (std::uint32_t j = 0; j < description.data; ++j) complete = complete && result.available[j];
        if (complete && assess) {
            const auto parity = encode();
            for (std::uint32_t j = 0; j < description.parity; ++j) if (result.available[description.data + j] && !FormatCrypto::equal(parity[j], result.bytes[description.data + j])) { damaged = true; ++report.damagedParity; }
        }
        if (assess) for (std::uint32_t j = 0; j < description.data; ++j) {
            const auto index = group + j * groups; if (blocks[index].repaired && blocks[index].copy != Copy::Missing) ++report.repairedBlocks;
        }
        return result;
    }
    bool block(std::uint32_t index, Bytes &plain, const Control &control) {
        check(control); require(index < blocks.size());
        if (lastBlock == index) { plain = lastPlain; return true; }
        const auto preference = blocks[index].copy; if (preference == Copy::Missing) return false;
        Bytes cipher;
        if (preference == Copy::First || preference == Copy::Second) {
            const auto &description = root.layout.blocks[index]; cipher.resize(description.plain + 16);
            if (input.read(preference == Copy::First ? description.first : description.second,cipher,control) == ReadResult::Missing) return false;
        } else if (const auto found = reconstructed.find(index); found != reconstructed.end()) {
            cipher = found->second.cipher; recent.splice(recent.begin(),recent,found->second.position);
        } else if (preference == Copy::Combined) {
            const auto &description = root.layout.blocks[index]; Bytes first(description.plain+16), second(description.plain+16);
            auto selection = blocks[index].selection;
            input.read(description.first,first,control); input.read(description.second,second,control);
            if (!combined(index,first,second,cipher,selection,false,control)) return false;
            remember(index,cipher);
        } else {
            const auto groups = std::uint32_t(root.layout.stripes.size()), group = index % groups;
            if (cachedStripe != group) { cached = stripe(group, false, control); cachedStripe = group; }
            const auto position = index / groups; if (!cached.available[position]) return false;
            const auto length = root.layout.blocks[index].plain + 16; cipher.assign(cached.bytes[position].begin(), cached.bytes[position].begin() + length);
        }
        if (!decrypt(index, cipher, plain)) return false;
        lastBlock = index; lastPlain = plain; return true;
    }
    bool decoded(std::uint64_t offset, std::uint64_t length, const Consume &consume, const Control &control) {
        require(offset <= root.layout.decoded && length <= root.layout.decoded - offset);
        for (std::uint64_t done = 0; done < length;) {
            check(control); const auto position = offset + done; const auto index = std::uint32_t(position / BlockSize); const auto within = std::uint32_t(position % BlockSize);
            Bytes plain; if (!block(index, plain, control)) return false;
            const auto count = std::size_t(std::min<std::uint64_t>(length - done, plain.size() - within));
            if (!count || !consume(View(plain).subspan(within, count))) return false;
            done += count;
        }
        return true;
    }
    bool decoded(std::uint64_t offset, Mutable output, const Control &control) {
        std::size_t written = 0;
        return decoded(offset, output.size(), [&](View chunk) { std::copy(chunk.begin(), chunk.end(), output.begin() + written); written += chunk.size(); return true; }, control) && written == output.size();
    }
    std::uint64_t virtualSize() const { return root.layout.decoded - 3 * root.manifestSize; }
    std::uint64_t physical(std::uint64_t offset) const { return offset + (offset < virtualSize() / 2 ? root.manifestSize : 2 * root.manifestSize); }
    bool recordBytes(std::uint64_t offset, std::uint64_t length, const Consume &consume, const Control &control) {
        const auto size = virtualSize(); require(offset <= size && length <= size - offset);
        const auto half = size / 2;
        if (offset < half) { const auto first = std::min(length, half - offset); if (!decoded(root.manifestSize + offset, first, consume, control)) return false; offset += first; length -= first; }
        return !length || decoded(2 * root.manifestSize + offset, length, consume, control);
    }
    bool recordBytes(std::uint64_t offset, Mutable output, const Control &control) {
        std::size_t written = 0;
        return recordBytes(offset, output.size(), [&](View chunk) { std::copy(chunk.begin(), chunk.end(), output.begin() + written); written += chunk.size(); return true; }, control) && written == output.size();
    }
    bool repairedRange(std::uint64_t offset, std::uint64_t length) const {
        const auto half = virtualSize() / 2;
        while (length) {
            const auto mapped = physical(offset); const auto boundary = offset < half ? half : virtualSize();
            const auto count = std::min({length, boundary - offset, std::uint64_t(BlockSize - mapped % BlockSize)});
            if (blocks[std::size_t(mapped / BlockSize)].repaired) return true;
            require(count != 0); offset += count; length -= count;
        }
        return false;
    }
    bool manifest(View bytes, std::vector<Record> &records) {
        if (bytes.size() != root.manifestSize) return false;
        Digest checksum{}, mac{}; const auto context = manifestContext(root, bytes);
        require(FormatCrypto::hmac(key->manifest(), context, mac), Error::Crypto);
        if (!digestEqual(mac, root.manifestMac)) return false;
        const auto malformed = []() -> bool { throw Failure{Error::InvalidRecord}; };
        if (bytes.size() < 64 || std::memcmp(bytes.data(), "NITOTOC5", 8) != 0 || number(bytes, 8, 2) != archiveVersion(root.metadata.purpose) || !zero(bytes.subspan(10, 2))
            || number(bytes, 12, 4) != root.records || number(bytes, 16, 8) != bytes.size() || !zero(bytes.subspan(56, 8))) return malformed();
        require(FormatCrypto::sha3(bytes.subspan(64), checksum), Error::Crypto);
        if (!digestEqual(checksum, bytes.subspan(24, 32))) return malformed();
        std::vector<Record> parsed; parsed.reserve(root.records); std::set<std::pair<std::uint16_t, std::string>> identities;
        std::size_t position = 64; std::uint64_t offset = 0, data = 0;
        for (std::uint32_t i = 0; i < root.records; ++i) {
            if (position > bytes.size() || 104 > bytes.size() - position) return malformed();
            const auto item = bytes.subspan(position, 104);
            Record record; record.type = RecordType(number(item, 0, 2)); const auto id = number(item, 4, 4), name = number(item, 8, 4);
            if (!permitted(root.metadata.purpose, root.metadata.mode, record.type) || number(item, 2, 2) || !id || id > 256 || name > 256 || number(item, 12, 4) != 128 + id + name
                || id + name > bytes.size() - position - 104) return malformed();
            record.offset = number(item, 16, 8); record.length = number(item, 24, 8); record.dataSize = number(item, 32, 8);
            if (record.offset != offset || record.dataSize > maxData(root.metadata.purpose) - data || record.length != 128 + id + name + record.dataSize || record.length > virtualSize() - offset) return malformed();
            std::copy_n(item.begin() + 40, 32, record.revision.begin()); std::copy_n(item.begin() + 72, 32, record.digest.begin());
            if (!digestEqual(record.revision, root.metadata.revision)) return malformed();
            record.id.assign(reinterpret_cast<const char *>(bytes.data() + position + 104), std::size_t(id)); record.name.assign(reinterpret_cast<const char *>(bytes.data() + position + 104 + id), std::size_t(name));
            if (!validText(record.id) || !validText(record.name, true) || !identities.emplace(std::uint16_t(record.type), record.id).second) return malformed();
            parsed.push_back(std::move(record)); position += std::size_t(104 + id + name); offset += parsed.back().length; data += parsed.back().dataSize;
        }
        if (position != bytes.size() || offset != virtualSize() || data != root.dataSize) return malformed();
        records = std::move(parsed); return true;
    }
    bool prefix(std::uint64_t offset, Record &record, const Control &control) {
        if (offset > virtualSize() || 128 > virtualSize() - offset) return false;
        std::array<Byte, 128> raw{}; if (!recordBytes(offset, raw, control)) return false;
        if (std::memcmp(raw.data(), "NITOREC5", 8) != 0 || number(raw, 10, 2) || !zero(View(raw).subspan(20, 4))) return false;
        const auto type = RecordType(number(raw, 8, 2)); const auto id = number(raw, 12, 4), name = number(raw, 16, 4), size = number(raw, 24, 8);
        if (!permitted(root.metadata.purpose, root.metadata.mode, type) || !id || id > 256 || name > 256 || size > maxData(root.metadata.purpose) || 128 + id + name > virtualSize() - offset
            || size > virtualSize() - offset - 128 - id - name || !digestEqual(View(raw).subspan(32, 32), root.metadata.revision)) return false;
        Bytes text(std::size_t(id + name)); if (!recordBytes(offset + 128, text, control)) return false;
        Record parsed; parsed.type = type; parsed.offset = offset; parsed.length = 128 + id + name + size; parsed.dataSize = size;
        parsed.id.assign(reinterpret_cast<const char *>(text.data()), std::size_t(id)); parsed.name.assign(reinterpret_cast<const char *>(text.data() + id), std::size_t(name));
        if (!validText(parsed.id) || !validText(parsed.name, true)) return false;
        auto context = domain("Nito/v5/record"); append(context, root.rootHash); appendNumber(context, offset, 8); append(context, View(raw).first(96)); append(context, text); Digest mac{};
        require(FormatCrypto::hmac(key->record(), context, mac), Error::Crypto);
        if (!digestEqual(mac, View(raw).subspan(96, 32))) return false;
        std::copy_n(raw.begin() + 32, 32, parsed.revision.begin()); std::copy_n(raw.begin() + 64, 32, parsed.digest.begin()); record = std::move(parsed); return true;
    }
    bool verify(Record &record, const Control &control, std::uint64_t *done=nullptr, std::uint64_t total=0) {
        Record actual; if (!prefix(record.offset, actual, control)) return false;
        if (actual.type != record.type || actual.id != record.id || actual.name != record.name || actual.length != record.length || actual.dataSize != record.dataSize
            || !digestEqual(actual.revision, record.revision) || !digestEqual(actual.digest, record.digest)) return false;
        FormatCrypto::Hash hash; const auto beginning = record.offset + record.length - record.dataSize;
        if (!recordBytes(beginning, record.dataSize, [&](View bytes) {
            if (!hash.add(bytes)) return false;
            if (done) { *done+=bytes.size(); progress(control,Stage::Validating,*done,total); }
            return true;
        }, control)) return false;
        Digest digest{}; require(hash.finish(digest), Error::Crypto); if (!digestEqual(digest, record.digest)) return false;
        record.health = RecordHealth::Authenticated; record.repaired = repairedRange(record.offset, record.length); return true;
    }
    void salvage(const Control &control) {
        const auto size = virtualSize(), half = size / 2; std::array<Byte, 7> carry{}; std::size_t carried = 0; std::uint64_t next = 0, data = 0;
        std::set<std::pair<std::uint16_t, std::string>> identities;
        for (std::uint64_t offset = 0; offset < size;) {
            check(control); const auto mapped = physical(offset); const auto boundary = offset < half ? half : size;
            const auto length = std::min({size - offset, boundary - offset, std::uint64_t(BlockSize - mapped % BlockSize)}); require(length != 0);
            Bytes plain; if (!block(std::uint32_t(mapped / BlockSize), plain, control)) { carried = 0; offset += length; continue; }
            Bytes search; search.reserve(carried + std::size_t(length)); append(search, View(carry).first(carried)); append(search, View(plain).subspan(std::size_t(mapped % BlockSize), std::size_t(length)));
            const auto base = offset - carried;
            for (std::size_t i = 0; i + 8 <= search.size(); ++i) {
                const auto position = base + i; if (position < next || std::memcmp(search.data() + i, "NITOREC5", 8) != 0) continue;
                Record record; if (!prefix(position, record, control) || !verify(record, control)) continue;
                require(report.records.size() < root.records && record.dataSize <= root.dataSize - data, Error::InvalidRecord);
                require(identities.emplace(std::uint16_t(record.type), record.id).second, Error::InvalidRecord);
                data += record.dataSize; next = position + record.length; report.records.push_back(std::move(record));
            }
            carried = std::min<std::size_t>(7, search.size()); std::copy_n(search.end() - carried, carried, carry.begin()); offset += length;
            progress(control, Stage::Validating, offset, size);
        }
    }
    void authenticate(const Credential &credential, const Control &control) {
        bool newer = false; auto candidates = roots(input, control, false, newer);
        require(!candidates.empty(), newer ? Error::UnsupportedVersion : Error::Invalid);
        std::vector<std::pair<Bytes, SecureMemory::LockedBytes>> derived;
        std::optional<Root> accepted; std::unique_ptr<KeySet> acceptedKey; bool badPrivate = false, badKey = false;
        Bytes authenticatedDescriptor;
        bool extended = false;
        for (std::size_t index = 0;; ++index) {
            if (index == candidates.size()) {
                if (accepted || extended) break;
                extended = true; auto found = roots(input, control, true, newer);
                for (auto &candidate : found) {
                    const auto duplicate = std::any_of(candidates.begin(), candidates.end(), [&](const auto &prior) { return FormatCrypto::equal(prior.root.descriptor, candidate.root.descriptor); });
                    if (!duplicate) candidates.push_back(std::move(candidate));
                }
                if (index == candidates.size()) break;
            }
            auto &candidate = candidates[index];
            check(control); auto &value = candidate.root; if (value.metadata.mode != credential.mode) continue;
            bool repaired = candidate.repaired; if (!decodeBootstrap(input, value, repaired, control)) continue;
            SecureMemory::LockedBytes master;
            if (credential.mode == Mode::Vault) { require(credential.secret.size() == 32, Error::WrongPassword); master.assign(credential.secret.begin(), credential.secret.end()); }
            else {
                require(credential.secret.size() <= 1024 && !credential.secret.empty(), Error::WrongPassword);
                Bytes tuple; append(tuple, View(value.descriptor).subspan(88, 32)); append(tuple, View(value.descriptor).subspan(228, 20));
                auto found = std::find_if(derived.begin(), derived.end(), [&](const auto &entry) { return entry.first == tuple; });
                if (found == derived.end()) { require(derived.size() < 3, Error::HeaderDamaged); SecureMemory::LockedBytes secret(32); require(FormatCrypto::argon(credential.secret, View(value.descriptor).subspan(88, 32), secret, control.canceled), Error::Crypto); derived.emplace_back(std::move(tuple), std::move(secret)); found = std::prev(derived.end()); }
                master.assign(found->second.begin(), found->second.end());
            }
            auto candidateKey = std::make_unique<KeySet>(); require(keys(master, value, *candidateKey), Error::Crypto);
            const bool unlocked = unlock(value, *candidateKey);
            if (value.headerAuthenticated) {
                if (authenticatedDescriptor.empty()) authenticatedDescriptor = value.descriptor;
                else require(FormatCrypto::equal(authenticatedDescriptor, value.descriptor), Error::HeaderDamaged);
            }
            if (!unlocked) { if (value.headerAuthenticated) badPrivate = true; else badKey = true; continue; }
            if (accepted) { require(FormatCrypto::equal(accepted->descriptor, value.descriptor), Error::HeaderDamaged); damaged = damaged || repaired; continue; }
            damaged = repaired; accepted = std::move(value); acceptedKey = std::move(candidateKey);
        }
        require(accepted.has_value(), badPrivate ? Error::HeaderDamaged : badKey ? Error::WrongPassword : Error::HeaderDamaged);
        root = std::move(*accepted); key = std::move(acceptedKey);
        require(source.size <= maxFile(root.metadata.purpose), Error::Limit);
        const auto canonical = rootFrame(root.descriptor); Bytes frame(RootSize);
        for (const auto position : root.layout.roots) { check(control); if (input.read(position,frame,control) != ReadResult::Complete || !FormatCrypto::equal(frame, canonical)) damaged = true; }
        report.publicInfo = root.publicInfo; report.publicInfo.repaired = damaged;
        report.metadata = root.metadata; report.truncated = source.size < root.layout.fileSize; report.publicInfo.truncated = report.truncated;
        if (source.size != root.layout.fileSize) damaged = true;
    }
    void scan(const Control &control) {
        blocks.resize(root.layout.blocks.size());
        std::uint64_t checked=0; const auto physicalBytes=root.layout.firstSize+root.layout.secondSize;
        progress(control,Stage::Checking,0,physicalBytes);
        for (std::uint32_t group=0;group<root.layout.stripes.size();++group) {
            stripe(group,true,control); const auto &description=root.layout.stripes[group];
            for (std::uint32_t position=0;position<description.data;++position) checked+=2ULL*(root.layout.blocks[group+position*root.layout.stripes.size()].plain+16);
            checked+=std::uint64_t(description.parity)*(description.width+64);
            progress(control,Stage::Checking,checked,physicalBytes);
        }
        Bytes accepted; std::vector<Record> records; std::size_t good = 0;
        for (const auto position : root.manifests) {
            check(control); Bytes bytes(std::size_t(root.manifestSize)); std::vector<Record> candidate;
            if (!decoded(position, bytes, control) || !manifest(bytes, candidate)) { damaged = true; continue; }
            if (!accepted.empty()) require(FormatCrypto::equal(accepted, bytes), Error::InvalidRecord);
            else { accepted = std::move(bytes); records = std::move(candidate); } ++good;
        }
        report.total = root.records;
        if (!good) { report.inventoryIncomplete = true; damaged = true; salvage(control); }
        else {
            report.records = std::move(records);
            std::uint64_t validated=0; progress(control,Stage::Validating,0,root.dataSize);
            for (auto &record:report.records) { check(control); if (!verify(record,control,&validated,root.dataSize)) damaged=true; }
            progress(control,Stage::Validating,validated,root.dataSize);
        }
        for (const auto &record : report.records) if (record.health == RecordHealth::Authenticated) ++report.readable;
        if (report.inventoryIncomplete || report.readable != report.total) report.health = report.readable ? Health::Partial : Health::Unreadable;
        else report.health = damaged || input.partial ? Health::Repaired : Health::Healthy;
        report.error = report.health == Health::Partial || report.health == Health::Unreadable ? (report.truncated ? Error::Incomplete : Error::Unreadable) : Error::None;
        unchanged(source); opened = true;
    }
};
Reader::Reader(Source source) : m_state(std::make_unique<State>(std::move(source))) {}
Reader::~Reader() = default;
Reader::Reader(Reader &&) noexcept = default;
Reader &Reader::operator=(Reader &&) noexcept = default;
const Report &Reader::report() const { return m_state->report; }
bool Reader::open(const Credential &credential, const Control &control) try {
    require(bool(m_state), Error::Invalid); const auto source = m_state->source; m_state = std::make_unique<State>(source);
    check(control); unchanged(m_state->source); m_state->authenticate(credential, control); m_state->scan(control); return true;
} catch (const Failure &failure) { if (m_state) { m_state->report.error = failure.error; m_state->report.health = Health::Unreadable; m_state->opened = false; } return false; }
  catch (const SecureMemory::LockError &) { if (m_state) { m_state->report.error = Error::Crypto; m_state->opened = false; } return false; }
  catch (const std::bad_alloc &) { if (m_state) { m_state->report.error = Error::Limit; m_state->opened = false; } return false; }
bool Reader::readRecord(std::size_t index, const Consume &consume, const Control &control) try {
    require(m_state && m_state->opened && index < m_state->report.records.size() && bool(consume), Error::InvalidRecord); auto &state = *m_state;
    auto &record = state.report.records[index]; require(record.health == RecordHealth::Authenticated, Error::InvalidRecord); unchanged(state.source); check(control);
    FormatCrypto::Hash hash; const auto offset = record.offset + record.length - record.dataSize;
    require(state.recordBytes(offset, record.dataSize, [&](View bytes) { return hash.add(bytes) && consume(bytes); }, control), Error::Unreadable);
    Digest digest{}; require(hash.finish(digest), Error::Crypto); require(digestEqual(digest, record.digest), Error::InvalidRecord); unchanged(state.source); return true;
} catch (const Failure &failure) { if (m_state) m_state->report.error = failure.error; return false; }
  catch (const SecureMemory::LockError &) { if (m_state) m_state->report.error = Error::Crypto; return false; }
  catch (const std::bad_alloc &) { if (m_state) m_state->report.error = Error::Limit; return false; }
}
