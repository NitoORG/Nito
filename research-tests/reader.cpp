#include "file_format5.h"
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace F = FileFormat5;
using Buffer = std::vector<F::Byte>;
namespace fs = std::filesystem;

void check(bool value, const std::string &message) {
    if (!value) throw std::runtime_error(message);
}

Buffer load(const fs::path &path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto size = input.tellg();
    check(size > 0 && size <= 8 * 1024 * 1024, "Missing or unexpected fixture size: " + path.filename().string());
    Buffer data(static_cast<std::size_t>(size), 0);
    input.seekg(0);
    check(bool(input.read(reinterpret_cast<char *>(data.data()), size)), "Cannot read fixture");
    return data;
}

F::Credential password(std::string_view value) {
    return {F::Mode::Password, {reinterpret_cast<const F::Byte *>(value.data()), value.size()}};
}

int main(int argc, char **argv) try {
    check(argc == 3, "Usage: check_reader intact|repair|relock FIXTURE_DIRECTORY");
    const std::string mode(argv[1]);
    check(mode == "intact" || mode == "repair" || mode == "relock", "Unknown scenario");
    const fs::path dir(argv[2]);
    const bool repair = mode == "repair";
    const auto file = load(dir / (repair ? "purpose-1-damaged.nito" : "purpose-1.nito"));
    F::Reader reader({file.size(), [&](std::uint64_t at, F::Mutable out) {
        if (at > file.size() || out.size() > file.size() - at) return false;
        std::copy_n(file.data() + at, out.size(), out.data());
        return true;
    }, [] { return true; }});
    check(reader.open(password("Nito-golden-password")), "Published backup could not be opened");
    const auto &r = reader.report();
    check(r.health == (repair ? F::Health::Repaired : F::Health::Healthy) &&
          r.error == F::Error::None && !r.inventoryIncomplete && !r.truncated, "Unexpected backup health");
    check(r.metadata.purpose == F::Purpose::Backup && r.metadata.mode == F::Mode::Password, "Wrong backup type");
    check(r.total == 3 && r.readable == 3 && r.records.size() == 3, "Incomplete record inventory");
    check(repair ? r.repairedBlocks > 0 : r.repairedBlocks == 0, "Unexpected repaired block count");
    const std::array<std::string_view,3> ids{"golden-1-0", "golden-2-1", "golden-8-2"};
    std::size_t total = 0;
    for (std::size_t i = 0; i < ids.size(); ++i) {
        const auto expected = load(dir / ("purpose-1-record-" + std::to_string(i) + ".bin"));
        const auto &record = r.records[i];
        check(record.health == F::RecordHealth::Authenticated && record.id == ids[i] &&
              record.dataSize == expected.size(), "Unexpected record metadata");
        std::size_t pos = 0;
        bool equal = true;
        const auto ok = reader.readRecord(i, [&](F::View chunk) {
            if (chunk.size() > expected.size() - pos ||
                !std::equal(chunk.begin(), chunk.end(), expected.begin() + pos)) {
                equal = false;
                return false;
            }
            pos += chunk.size();
            return true;
        });
        check(ok && equal && pos == expected.size(), "Restored bytes differ for record " + std::to_string(i));
        total += pos;
    }
    const auto repaired = r.repairedBlocks;
    std::cout << mode << ": records=3 matching_bytes=" << total << " repaired_blocks=" << repaired << '\n';
    if (mode == "relock") {
        check(!reader.open(password("Different-test-password")), "Wrong password was accepted");
        check(reader.report().error == F::Error::WrongPassword && reader.report().records.empty(),
              "Wrong-password result or stale inventory");
        for (std::size_t i = 0; i < ids.size(); ++i) {
            bool delivered = false;
            const auto ok = reader.readRecord(i, [&](F::View) { delivered = true; return true; });
            check(!ok && !delivered, "Reader exposed a previous record after failed authentication");
        }
        std::cout << "relock: rejected=WrongPassword visible_records=0 delivery_callbacks=0\n";
    }
    return 0;
} catch (const std::exception &error) {
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
}
