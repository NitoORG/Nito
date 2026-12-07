#include "format_crypto.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <algorithm>
#include <chrono>
#include <limits>
#include <mutex>
#include <thread>

namespace {
using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfContext = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;
constexpr std::size_t MaximumBlock = 65536;
void clear(SecureMemory::Bytes &value) { SecureMemory::Bytes old; old.swap(value); }
#ifdef NITO_FORMAT_TESTING
thread_local SecureMemory::Bytes fixedEntropy;
thread_local bool fixed = false;
thread_local std::size_t fixedOffset = 0;
#endif
}
bool FormatCrypto::random(Mutable value) {
#ifdef NITO_FORMAT_TESTING
    if (fixed) {
        if (fixedOffset > fixedEntropy.size() || value.size() > fixedEntropy.size() - fixedOffset) return false;
        std::copy_n(fixedEntropy.data() + fixedOffset, value.size(), value.data()); fixedOffset += value.size(); return true;
    }
#endif
    return value.size() <= std::size_t(std::numeric_limits<int>::max())
        && (value.empty() || RAND_bytes(value.data(), int(value.size())) == 1);
}
bool FormatCrypto::equal(View a, View b) {
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}
bool FormatCrypto::argon(View password, View salt, Mutable key, const Cancel &cancel) {
    if (password.empty() || password.size() > 1024 || salt.size() != 32 || key.size() != 32) return false;
    static std::mutex memory;
    std::unique_lock guard(memory, std::defer_lock);
    while (!guard.try_lock()) {
        if (cancel && cancel()) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (cancel && cancel()) return false;
    Kdf algorithm(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
    KdfContext context(algorithm ? EVP_KDF_CTX_new(algorithm.get()) : nullptr, EVP_KDF_CTX_free);
    std::uint32_t memoryKiB = 131072, passes = 3, lanes = 4, threads = 1, version = 0x13, clean = 1;
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<Byte *>(password.data()), password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<Byte *>(salt.data()), salt.size()),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memoryKiB),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_EARLY_CLEAN, &clean),
        OSSL_PARAM_construct_end()
    };
    const auto success = context && EVP_KDF_derive(context.get(), key.data(), key.size(), parameters) == 1;
    if (!success || (cancel && cancel())) { OPENSSL_cleanse(key.data(), key.size()); return false; }
    return true;
}
bool FormatCrypto::hkdf(View master, View salt, View info, Mutable key) {
    if (master.empty() || master.size() > 1024 || salt.size() != 32 || info.empty() || info.size() > 512 || key.size() != 32) return false;
    Kdf algorithm(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    KdfContext context(algorithm ? EVP_KDF_CTX_new(algorithm.get()) : nullptr, EVP_KDF_CTX_free);
    char digest[] = "SHA256";
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<Byte *>(master.data()), master.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<Byte *>(salt.data()), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<Byte *>(info.data()), info.size()),
        OSSL_PARAM_construct_end()
    };
    return context && EVP_KDF_derive(context.get(), key.data(), key.size(), parameters) == 1;
}
bool FormatCrypto::sha3(View value, Digest &digest) {
    unsigned size = 0;
    return EVP_Digest(value.data(), value.size(), digest.data(), &size, EVP_sha3_256(), nullptr) == 1 && size == digest.size();
}
bool FormatCrypto::hmac(View key, View value, Digest &digest) {
    if (key.size() != 32) return false;
    std::size_t size = 0;
    return EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(), value.data(), value.size(),
                     digest.data(), digest.size(), &size) != nullptr && size == digest.size();
}
bool FormatCrypto::encrypt(View key, View nonce, View aad, View plain, SecureMemory::Bytes &cipher) {
    clear(cipher);
    if (key.size() != 32 || nonce.size() != 12 || plain.size() > MaximumBlock || aad.size() > 2 * MaximumBlock) return false;
    Context context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    SecureMemory::Bytes output(plain.size() + EVP_MAX_BLOCK_LENGTH + 16);
    int size = 0, final = 0;
    if (!context || EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) != 1
        || EVP_EncryptUpdate(context.get(), nullptr, &size, aad.data(), int(aad.size())) != 1
        || EVP_EncryptUpdate(context.get(), output.data(), &size, plain.data(), int(plain.size())) != 1
        || EVP_EncryptFinal_ex(context.get(), output.data() + size, &final) != 1
        || std::size_t(size + final) != plain.size()
        || EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG, 16, output.data() + plain.size()) != 1) return false;
    output.resize(plain.size() + 16); cipher.swap(output); return true;
}
bool FormatCrypto::decrypt(View key, View nonce, View aad, View cipher, SecureMemory::Bytes &plain) {
    clear(plain);
    if (key.size() != 32 || nonce.size() != 12 || cipher.size() < 16 || cipher.size() > MaximumBlock + 16 || aad.size() > 2 * MaximumBlock) return false;
    Context context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    const auto count = cipher.size() - 16;
    SecureMemory::Bytes output(count + EVP_MAX_BLOCK_LENGTH);
    int size = 0, final = 0;
    if (!context || EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) != 1
        || EVP_DecryptUpdate(context.get(), nullptr, &size, aad.data(), int(aad.size())) != 1
        || EVP_DecryptUpdate(context.get(), output.data(), &size, cipher.data(), int(count)) != 1
        || EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG, 16, const_cast<Byte *>(cipher.data() + count)) != 1
        || EVP_DecryptFinal_ex(context.get(), output.data() + size, &final) != 1
        || std::size_t(size + final) != count) return false;
    output.resize(count); plain.swap(output); return true;
}
struct FormatCrypto::Hash::State {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    bool valid = context && EVP_DigestInit_ex(context, EVP_sha3_256(), nullptr) == 1;
    ~State() { EVP_MD_CTX_free(context); }
};
FormatCrypto::Hash::Hash() : m_state(std::make_unique<State>()) {}
FormatCrypto::Hash::~Hash() = default;
FormatCrypto::Hash::Hash(Hash &&) noexcept = default;
FormatCrypto::Hash &FormatCrypto::Hash::operator=(Hash &&) noexcept = default;
bool FormatCrypto::Hash::add(View bytes) {
    if (!m_state || !m_state->valid) return false;
    m_state->valid = EVP_DigestUpdate(m_state->context, bytes.data(), bytes.size()) == 1;
    return m_state->valid;
}
bool FormatCrypto::Hash::finish(Digest &value) {
    if (!m_state || !m_state->valid) return false;
    unsigned size = 0;
    const auto success = EVP_DigestFinal_ex(m_state->context, value.data(), &size) == 1 && size == value.size();
    m_state->valid = false; return success;
}
#ifdef NITO_FORMAT_TESTING
void FormatCrypto::Testing::entropy(View bytes) {
    clear(fixedEntropy); fixedEntropy.assign(bytes.begin(), bytes.end()); fixedOffset = 0; fixed = true;
}
void FormatCrypto::Testing::clearEntropy() { clear(fixedEntropy); fixedOffset = 0; fixed = false; }
#endif
