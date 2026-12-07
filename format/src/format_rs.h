#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace FormatRs {
using Byte = std::uint8_t;
using Cancel = std::function<bool()>;
inline constexpr std::size_t MaximumData = 20, MaximumParity = 8;
class Code {
public:
    Code(std::size_t data, std::size_t parity);
    bool valid() const { return m_data != 0; }
    std::size_t data() const { return m_data; }
    std::size_t parity() const { return m_parity; }
    Byte coefficient(std::size_t row, std::size_t column) const;
    bool encode(std::span<const std::span<const Byte>> input,
                std::span<const std::span<Byte>> output, const Cancel &cancel = {}) const;
    bool recover(std::span<const std::span<Byte>> shards, std::span<const Byte> available,
                 const Cancel &cancel = {}) const;
private:
    std::size_t m_data = 0, m_parity = 0;
    std::vector<Byte> m_matrix;
};
}
