#pragma once
#include "secure_memory.h"
#include <functional>
#include <span>
#include <vector>

namespace VaultPasswordCsv {
using Bytes = SecureMemory::Bytes;
using Input = std::span<const unsigned char>;
using Row = std::span<const Input>;
inline constexpr size_t MaximumBytes = 16 * 1024 * 1024;
inline constexpr size_t MaximumField = 64 * 1024;
inline constexpr size_t MaximumColumns = 64;
inline constexpr size_t MaximumRows = 100000;
enum class Result { Complete, InvalidHeader, InvalidInput, Limit, Stopped };
struct Counts { size_t readable = 0, invalid = 0; };
enum class WriteResult { Ready, Formula, FieldTooLong, Invalid, Limit };
WriteResult appendRow(const Row &, Bytes &output, size_t &blockedColumn);
using Consumer = std::function<bool(const Row &, bool header)>;
Result read(Input, const Consumer &, Counts &, char delimiter = ',', size_t *headerEnd = nullptr);
}
