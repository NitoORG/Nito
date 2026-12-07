#include "format_rs.h"
#include <algorithm>
#include <array>
#include <limits>

namespace {
using Byte = FormatRs::Byte;
struct Tables {
    std::array<Byte, 510> exponent{};
    std::array<Byte, 256> logarithm{};
    std::array<std::array<Byte, 256>, 256> product{};
    constexpr Tables() {
        unsigned value = 1;
        for (unsigned i = 0; i < 255; ++i) {
            exponent[i] = Byte(value); logarithm[value] = Byte(i);
            value <<= 1;
            if (value & 256) value ^= 0x11d;
        }
        for (unsigned i = 255; i < 510; ++i) exponent[i] = exponent[i - 255];
        for (unsigned a = 1; a < 256; ++a)
            for (unsigned b = 1; b < 256; ++b)
                product[a][b] = exponent[unsigned(logarithm[a]) + unsigned(logarithm[b])];
    }
};
constexpr Tables tables;
static_assert(tables.product[0x80][2] == 0x1d && tables.product[3][2] == 6);
Byte power(Byte value, std::size_t exponent) {
    if (!exponent) return 1;
    return value ? tables.exponent[(std::size_t(tables.logarithm[value]) * exponent) % 255] : 0;
}
bool inverse(std::span<const Byte> input, std::size_t size, std::vector<Byte> &output) {
    if (!size || size > FormatRs::MaximumData || input.size() != size * size) return false;
    std::array<Byte, FormatRs::MaximumData * FormatRs::MaximumData * 2> work{};
    const auto width = 2 * size;
    for (std::size_t row = 0; row < size; ++row) {
        std::copy_n(input.data() + row * size, size, work.data() + row * width);
        work[row * width + size + row] = 1;
    }
    for (std::size_t column = 0; column < size; ++column) {
        auto pivot = column;
        while (pivot < size && !work[pivot * width + column]) ++pivot;
        if (pivot == size) return false;
        if (pivot != column)
            for (std::size_t x = 0; x < width; ++x) std::swap(work[pivot * width + x], work[column * width + x]);
        const auto divisor = tables.exponent[255 - tables.logarithm[work[column * width + column]]];
        for (std::size_t x = 0; x < width; ++x)
            work[column * width + x] = tables.product[divisor][work[column * width + x]];
        for (std::size_t row = 0; row < size; ++row) if (row != column) {
            const auto factor = work[row * width + column];
            if (factor) for (std::size_t x = 0; x < width; ++x)
                work[row * width + x] ^= tables.product[factor][work[column * width + x]];
        }
    }
    output.resize(size * size);
    for (std::size_t row = 0; row < size; ++row)
        std::copy_n(work.data() + row * width + size, size, output.data() + row * size);
    return true;
}
bool stopped(const FormatRs::Cancel &cancel) { return cancel && cancel(); }
bool combine(std::span<const std::span<const Byte>> input, std::span<const Byte> factors,
             std::span<Byte> output, const FormatRs::Cancel &cancel) {
    if (input.size() != factors.size() || stopped(cancel)) return false;
    for (const auto value : input) if (value.size() != output.size()) return false;
    std::fill(output.begin(), output.end(), 0);
    for (std::size_t column = 0; column < input.size(); ++column) {
        const auto factor = factors[column];
        if (!factor) continue;
        const auto &lookup = tables.product[factor];
        for (std::size_t base = 0; base < output.size(); base += 4096) {
            if (stopped(cancel)) return false;
            const auto end = std::min(output.size(), base + 4096);
            if (factor == 1) {
                for (auto i = base; i < end; ++i) output[i] ^= input[column][i];
            } else {
                for (auto i = base; i < end; ++i) output[i] ^= lookup[input[column][i]];
            }
        }
    }
    return !stopped(cancel);
}
}

FormatRs::Code::Code(std::size_t data, std::size_t parity) {
    if (!data || data > MaximumData || !parity || parity > MaximumParity) return;
    std::vector<Byte> vandermonde((data + parity) * data), top(data * data), inverted;
    for (std::size_t row = 0; row < data + parity; ++row)
        for (std::size_t column = 0; column < data; ++column)
            vandermonde[row * data + column] = power(Byte(row), column);
    std::copy_n(vandermonde.begin(), top.size(), top.begin());
    if (!inverse(top, data, inverted)) return;
    m_matrix.resize(vandermonde.size());
    for (std::size_t row = 0; row < data + parity; ++row)
        for (std::size_t column = 0; column < data; ++column)
            for (std::size_t i = 0; i < data; ++i)
                m_matrix[row * data + column] ^= tables.product[vandermonde[row * data + i]][inverted[i * data + column]];
    m_data = data; m_parity = parity;
}
FormatRs::Byte FormatRs::Code::coefficient(std::size_t row, std::size_t column) const {
    return row < m_data + m_parity && column < m_data ? m_matrix[row * m_data + column] : 0;
}
bool FormatRs::Code::encode(std::span<const std::span<const Byte>> input,
                            std::span<const std::span<Byte>> output, const Cancel &cancel) const {
    if (!valid() || input.size() != m_data || output.size() != m_parity || input.empty()) return false;
    for (const auto value : output) if (value.size() != input.front().size()) return false;
    for (std::size_t row = 0; row < m_parity; ++row)
        if (!combine(input, std::span(m_matrix).subspan((m_data + row) * m_data, m_data), output[row], cancel)) return false;
    return !stopped(cancel);
}
bool FormatRs::Code::recover(std::span<const std::span<Byte>> shards, std::span<const Byte> available,
                             const Cancel &cancel) const {
    if (!valid() || shards.size() != m_data + m_parity || available.size() != shards.size()) return false;
    std::vector<Byte> selected;
    for (std::size_t i = 0; i < shards.size() && selected.size() < m_data; ++i)
        if (available[i]) selected.push_back(Byte(i));
    if (selected.size() != m_data) return false;
    const auto width = shards.front().size();
    for (const auto value : shards) if (value.size() != width) return false;
    std::vector<Byte> rows(m_data * m_data), inverted;
    std::vector<std::span<const Byte>> input;
    for (std::size_t row = 0; row < m_data; ++row) {
        std::copy_n(m_matrix.data() + std::size_t(selected[row]) * m_data, m_data, rows.data() + row * m_data);
        input.emplace_back(shards[selected[row]]);
    }
    if (!inverse(rows, m_data, inverted)) return false;
    for (std::size_t row = 0; row < m_data; ++row) if (!available[row])
        if (!combine(input, std::span(inverted).subspan(row * m_data, m_data), shards[row], cancel)) return false;
    return !stopped(cancel);
}
