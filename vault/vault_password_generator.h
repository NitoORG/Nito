#pragma once
#include "secure_memory.h"

namespace VaultPasswordGenerator {
struct Options {
    int length = 20;
    bool lowercase = true;
    bool uppercase = true;
    bool digits = true;
    bool punctuation = true;
    bool avoidAmbiguous = false;
};
inline constexpr int MinimumLength = 8;
inline constexpr int MaximumLength = 128;
bool generate(const Options &, SecureMemory::Bytes &output);
}
