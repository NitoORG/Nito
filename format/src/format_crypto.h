#pragma once
#include "secure_memory.h"
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string_view>

namespace FormatCrypto {
using Byte = std::uint8_t;
using View = std::span<const Byte>;
using Mutable = std::span<Byte>;
using Digest = std::array<Byte, 32>;
using Cancel = std::function<bool()>;
bool random(Mutable);
bool equal(View, View);
bool argon(View password, View salt, Mutable key, const Cancel &cancel = {});
bool hkdf(View master, View salt, View info, Mutable key);
bool sha3(View, Digest &);
bool hmac(View key, View value, Digest &);
bool encrypt(View key, View nonce, View aad, View plain, SecureMemory::Bytes &cipher);
bool decrypt(View key, View nonce, View aad, View cipher, SecureMemory::Bytes &plain);
class Hash {
public:
    Hash();
    ~Hash();
    Hash(const Hash &) = delete;
    Hash &operator=(const Hash &) = delete;
    Hash(Hash &&) noexcept;
    Hash &operator=(Hash &&) noexcept;
    bool add(View);
    bool finish(Digest &);
private:
    struct State;
    std::unique_ptr<State> m_state;
};
#ifdef NITO_FORMAT_TESTING
namespace Testing {
void entropy(View);
void clearEntropy();
}
#endif
}
